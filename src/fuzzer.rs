#[cfg(windows)]
use std::ptr::write_volatile;
use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
#[allow(unused_imports)]
use libafl::Fuzzer; // This may be marked unused, but will make the compiler give you crucial error messages
use libafl::{
    corpus::minimizer::MapCorpusMinimizer,
    events::{Event, EventFirer, EventWithStats, ExecStats},
    feedback_or,
    feedbacks::{CrashFeedback, MapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::StdFuzzer,
    mutators::HavocScheduledMutator,
    observers::{CanTrack, MultiMapObserver, TimeObserver},
    schedulers::{
        IndexesLenTimeMinimizerScheduler, PowerQueueScheduler, powersched::PowerSchedule,
        testcase_score::LenTimeMulTestcasePenalty,
    },
    stages::{CalibrationStage, StdPowerMutationalStage},
    state::HasExecutions,
};
use libafl_bolts::{current_time, prelude::OwnedMutSlice, tuples::tuple_list};
use tracing::error;

use crate::{
    configuration::Configuration,
    coverage_clients::{
        CoverageClient,
        endpoint::{EndpointCoverageClient, setup_endpoint_coverage},
        setup_line_coverage, validate_instrumentation,
    },
    executor::{CampaignStopReason, SequenceExecutor},
    initial_corpus::minimize_corpus,
    input::OpenApiInput,
    monitors::{PhaseSummary, construct_event_mgr, write_campaign_report},
    openapi::{parse_api_spec, spec::Spec},
    openapi_mutator::havoc_mutations_openapi,
    reporting::generate_report_path,
    state::OpenApiFuzzerState,
    types::{
        CombinedMapObserverType, CoverageFeedbackType, ObserversTupleType, OpenApiFuzzerStateType,
        SchedulerType,
    },
};

lazy_static! {
    static ref API: Result<Box<Spec>, anyhow::Error> = Configuration::get()
        .map_err(anyhow::Error::msg)
        .and_then(parse_api_spec);
}

/// Main fuzzer function.
///
/// Sets up the various nuts and bolts required by LibAFL and runs the fuzzer until the configured
/// timeout is reached, or until a (ctrl-c) interrupt is caught.
pub fn fuzz() -> Result<()> {
    // Preparatory stuff
    let config = &Configuration::get().map_err(anyhow::Error::msg)?;
    crate::setup_logging(config);
    let api = API.as_ref().map_err(anyhow::Error::msg)?;
    let report_path = config.report.then(generate_report_path);

    let initial_corpus = crate::initial_corpus::initialize_corpus(
        api,
        config.initial_corpus.as_deref(),
        &report_path.as_deref(),
    );
    let mut state_uninit = OpenApiFuzzerState::new_uninit(initial_corpus, *api.clone())?;

    let mutator_openapi = HavocScheduledMutator::new(havoc_mutations_openapi());

    // Event manager
    let mut mgr = construct_event_mgr();

    // Observers & feedback initialization
    let mut endpoint_coverage_client = setup_endpoint_coverage(api)?;
    let (mut code_coverage_client, otel_trace_processing_metrics) =
        setup_line_coverage(config, &report_path)?;

    tracing::info!(
        coverage_mode = config.coverage_configuration.type_str(),
        "Coverage guidance configured"
    );
    let combined_map_observer: CombinedMapObserverType<'_> =
        construct_observer(&mut endpoint_coverage_client, &mut code_coverage_client);
    let time_observer = TimeObserver::new("time");
    let time_feedback = TimeFeedback::new(&time_observer);
    let coverage_feedback: CoverageFeedbackType = MapFeedback::new(&combined_map_observer);

    // Stages
    let calibration = CalibrationStage::new(&coverage_feedback);
    let power: StdPowerMutationalStage<_, _, OpenApiInput, _, _, _> =
        StdPowerMutationalStage::new(mutator_openapi);
    // The order of the stages matter!
    let mut stages = tuple_list!(calibration, power);

    // Scheduler
    let scheduler = construct_scheduler(config, &mut state_uninit, &combined_map_observer);

    // Corpus minimizer
    let minimizer: MapCorpusMinimizer<_, _, _, _, _, _, LenTimeMulTestcasePenalty> =
        MapCorpusMinimizer::new(&combined_map_observer);

    // Initialize state
    // A run is a "solution" if the target crashed, or if it timed out (which
    // catches time-based blind injection payloads, e.g. SQL SLEEP/WAITFOR DELAY,
    // that don't produce a distinctive crash but do make the request run over
    // the configured timeout).
    let mut objective = feedback_or!(CrashFeedback::new(), TimeoutFeedback::new());
    let mut collective_feedback = feedback_or!(
        coverage_feedback,
        time_feedback, // Time feedback, this one does not need a feedback state
    );
    let mut state = state_uninit.initialize(&mut objective, &mut collective_feedback)?;

    // Fuzzer
    let mut fuzzer = StdFuzzer::new(scheduler, collective_feedback, objective);

    // Stop early in case something's wrong with the code instrumentation
    validate_instrumentation(config, &mut code_coverage_client);

    // Create the executor for an in-process function with just one observer
    let collective_observer: ObserversTupleType = tuple_list!(combined_map_observer, time_observer);
    let mut executor = SequenceExecutor::new(
        collective_observer,
        api,
        config,
        code_coverage_client,
        endpoint_coverage_client,
        otel_trace_processing_metrics,
    )?;

    // Minimize corpus
    let minimization_counts = executor.execution_counts();
    let minimization_start = Instant::now();
    minimize_corpus(&mut mgr, minimizer, &mut state, &mut fuzzer, &mut executor)
        .context("Error during corpus minimization")?;
    let minimization = PhaseSummary::new(
        minimization_start.elapsed(),
        minimization_counts,
        executor.execution_counts(),
    );

    tracing::debug!("Starting fuzzing loop");
    let fuzzing_counts = executor.execution_counts();
    let fuzzing_start = executor.start_timer();
    let mut fuzz_error = None;
    loop {
        if let Err(err) = executor.drain_otel_promotions(&mut fuzzer, &mut state, &mut mgr) {
            fuzz_error =
                Some(anyhow::Error::new(err).context("Error processing coverage feedback"));
            break;
        }

        match fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr) {
            Ok(_) => (),
            Err(libafl_bolts::Error::ShuttingDown) => {
                break;
            }
            Err(err) => {
                fuzz_error = Some(anyhow::Error::new(err).context("Error in the fuzz loop"));
                break;
            }
        };

        if let Err(err) = executor.drain_otel_promotions(&mut fuzzer, &mut state, &mut mgr) {
            fuzz_error =
                Some(anyhow::Error::new(err).context("Error processing coverage feedback"));
            break;
        }

        // send update of execution data to the monitor
        let executions = *state.executions();
        if let Err(e) = mgr.fire(
            &mut state,
            EventWithStats::new(Event::Heartbeat, ExecStats::new(current_time(), executions)),
        ) {
            error!(error = ?e, "Failed to publish campaign heartbeat")
        }
    }

    let fuzzing = PhaseSummary::new(
        fuzzing_start.elapsed(),
        fuzzing_counts,
        executor.execution_counts(),
    );

    // Coverage reporting
    if matches!(
        config.coverage_configuration,
        crate::configuration::CoverageConfiguration::Otel { .. }
    ) {
        // Give batched OTEL exporters a short grace period before the final snapshot.
        thread::sleep(Duration::from_secs(6));
    }
    executor.report_final_coverage_and_stats(&state);
    executor.generate_coverage_report_if_path(report_path.as_deref());
    executor.generate_wfc_report_if_requested(&state, report_path.as_deref());

    let stop_reason = if fuzz_error.is_some() {
        CampaignStopReason::FuzzerError
    } else {
        executor
            .stop_reason()
            .unwrap_or(CampaignStopReason::Unknown)
    };
    tracing::info!(reason = stop_reason.as_str(), "Fuzzing campaign stopped");
    write_campaign_report(
        &mut std::io::stdout().lock(),
        config.output_format,
        &minimization,
        &fuzzing,
        executor.findings_observed(),
        stop_reason,
    )
    .context("Failed to write campaign report")?;

    if let Some(err) = fuzz_error {
        return Err(err);
    }
    if stop_reason == CampaignStopReason::TransportError {
        anyhow::bail!("Campaign stopped after a transport error");
    }
    Ok(())
}

fn construct_scheduler<'a>(
    config: &'static Configuration,
    state: &mut OpenApiFuzzerStateType,
    combined_map_observer: &CombinedMapObserverType<'a>,
) -> SchedulerType<'a> {
    IndexesLenTimeMinimizerScheduler::new(
        combined_map_observer,
        PowerQueueScheduler::new(
            state,
            combined_map_observer,
            PowerSchedule::new(config.power_schedule),
        ),
    )
}

fn construct_observer<'a>(
    endpoint_coverage_client: &mut Arc<Mutex<EndpointCoverageClient>>,
    code_coverage_client: &mut Box<dyn CoverageClient>,
) -> CombinedMapObserverType<'a> {
    // Safety: libafl wants to read the coverage map directly that we also update in the harness;
    // this is only possible if it does not touch the map while the harness is running. In
    // single-thread fuzzing this is feasible, but it will likely prevent any kind of
    // multi-threading approach.
    MultiMapObserver::new("all_maps", unsafe {
        vec![
            OwnedMutSlice::from_raw_parts_mut(
                endpoint_coverage_client.get_coverage_ptr(),
                endpoint_coverage_client.get_coverage_len(),
            ),
            OwnedMutSlice::from_raw_parts_mut(
                code_coverage_client.get_coverage_ptr(),
                code_coverage_client.get_coverage_len(),
            ),
        ]
    })
    .track_indices()
}
