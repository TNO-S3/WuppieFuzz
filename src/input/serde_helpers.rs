//! Helper functions for (de)serializing Inputs.
//!
//! The yaml structure for requests has slightly different formats for the parameters
//! and the request body, but internally they are the same type. This requires a
//! conversion to an intermediate type, which happens in this module.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as base64};
use serde::{
    de::{Deserialize, Deserializer, Error},
    ser::{Serialize, Serializer},
};
use serde_yaml::{
    Value,
    value::{Tag, TaggedValue},
};

use super::{Body, Method, OpenApiRequest, ParameterContents, parameter::ParameterKind};
use crate::input::parameter::{IReference, OReference, SimpleValue};

/// A helper struct to serialize `OpenApiRequest`s. It is identical to the
/// original, but the contained `Body` type is serialized differently.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SerializableOpenApiRequest {
    method: Method,
    path: String,

    #[serde(with = "body_serde")]
    #[serde(default, skip_serializing_if = "Body::is_empty")]
    body: Body,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    parameters: BTreeMap<(String, ParameterKind), ParameterContents>,
}

impl From<OpenApiRequest> for SerializableOpenApiRequest {
    fn from(request: OpenApiRequest) -> Self {
        Self {
            method: request.method,
            path: request.path,
            body: request.body,
            parameters: request.parameters,
        }
    }
}

impl From<SerializableOpenApiRequest> for OpenApiRequest {
    fn from(request: SerializableOpenApiRequest) -> Self {
        Self {
            method: request.method,
            path: request.path,
            body: request.body,
            parameters: request.parameters,
        }
    }
}

mod body_serde {
    use super::*;

    pub fn serialize<S>(body: &Body, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde_yaml::with::singleton_map::serialize(body, serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Body, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        value_to_body(value).map_err(D::Error::custom)
    }

    /// Convert YAML `Value` to `Body` enum.
    ///
    /// Accepts either tagged values (`!ApplicationJson`) or singleton maps (`ApplicationJson: {...}`).
    /// Strips `!` prefix from tags, extracts variant + inner value, then dispatches to `body_from_variant`.
    fn value_to_body(value: Value) -> Result<Body, serde_yaml::Error> {
        match value {
            Value::Tagged(tagged) => {
                let TaggedValue { tag, value } = *tagged;
                body_from_variant(tag.to_string().trim_start_matches('!'), value)
            }
            Value::Mapping(map) if map.len() == 1 => {
                let (variant, value) = map.into_iter().next().expect("map length checked above");
                match variant {
                    Value::String(variant) => body_from_variant(&variant, value),
                    other => Err(Error::custom(format!(
                        "body variant must be a string, got {other:?}"
                    ))),
                }
            }
            other => Err(Error::custom(format!(
                "body must be a tagged value or singleton map, got {other:?}"
            ))),
        }
    }

    /// Map variant name to `Body` constructor, deserialize inner value.
    ///
    /// Valid variants: `Empty`, `TextPlain`, `ApplicationJson`, `XWwwFormUrlencoded`.
    /// Each (except `Empty`) deserializes its paired `Value` using `serde_yaml::from_value`.
    fn body_from_variant(variant: &str, value: Value) -> Result<Body, serde_yaml::Error> {
        match variant {
            "Empty" => Ok(Body::Empty),
            "TextPlain" => Ok(Body::TextPlain(serde_yaml::from_value(value)?)),
            "ApplicationJson" => Ok(Body::ApplicationJson(serde_yaml::from_value(value)?)),
            "XWwwFormUrlencoded" => Ok(Body::XWwwFormUrlencoded(serde_yaml::from_value(value)?)),
            other => Err(Error::custom(format!("unknown body variant {other}"))),
        }
    }
}

impl Serialize for ParameterContents {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            // These serialize normally:
            ParameterContents::Object(map) => map.serialize(serializer),
            ParameterContents::Array(arr) => arr.serialize(serializer),
            ParameterContents::LeafValue(v) => v.serialize(serializer),
            ParameterContents::Bytes(b) => {
                // First, serialize the bytes to base64 string
                let encoded_str = base64.encode(b);
                // Then wrap in a tagged value
                let tagged = Value::Tagged(Box::new(TaggedValue {
                    tag: Tag::new("RawBytes"),
                    value: Value::String(encoded_str),
                }));

                tagged.serialize(serializer)
            }

            // Custom tagged YAML serialization:
            ParameterContents::OReference(r) => {
                let val = serde_yaml::to_value(r).map_err(serde::ser::Error::custom)?;
                let tagged = Value::Tagged(Box::new(TaggedValue {
                    tag: Tag::new("ReferenceToEarlierResponse"),
                    value: val,
                }));
                tagged.serialize(serializer)
            }

            ParameterContents::IReference(r) => {
                let val = serde_yaml::to_value(r).map_err(serde::ser::Error::custom)?;
                let tagged = Value::Tagged(Box::new(TaggedValue {
                    tag: Tag::new("ReferenceToEarlierRequest"),
                    value: val,
                }));
                tagged.serialize(serializer)
            }
        }
    }
}

// Helper: convert serde_yaml::Value -> ParameterContents (recursive)
fn value_to_parameter_contents(val: Value) -> Result<ParameterContents, serde_yaml::Error> {
    use serde_yaml::value::TaggedValue;

    match val {
        Value::Tagged(boxed) => {
            let TaggedValue { tag, value } = *boxed;
            match tag.to_string().as_str() {
                "!ReferenceToEarlierResponse" => {
                    // Deserialize the inner mapping directly into OReference
                    let inner: OReference = serde_yaml::from_value(value)?;
                    Ok(ParameterContents::OReference(inner))
                }
                "!ReferenceToEarlierRequest" => {
                    let inner: IReference = serde_yaml::from_value(value)?;
                    Ok(ParameterContents::IReference(inner))
                }
                "!RawBytes" => {
                    // The value should be a string, decode base64
                    if let Value::String(s) = value.clone() {
                        let bytes = base64
                            .decode(s)
                            .expect("Failed to decode Base64-encoding into bytes.");
                        Ok(ParameterContents::Bytes(bytes))
                    } else {
                        Err(serde::de::Error::custom("RawBytes must be a string"))
                    }
                }
                // For any other tag (e.g. !String, !ApplicationJson, !Object, !Array, !RawBytes)
                // we drop the tag and recurse on the inner value.
                _ => value_to_parameter_contents(value),
            }
        }

        Value::Mapping(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                // YAML keys can be non-strings. Convert to string when possible.
                let key_str = match k {
                    Value::String(s) => s,
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    // If keys are complex nodes, you can choose how to handle them.
                    other => {
                        // Use YAML serialization as fallback to produce a key string
                        let s = serde_yaml::to_string(&other)?;
                        // trim newlines that serde_yaml::to_string may add
                        out.insert(s.trim().to_string(), value_to_parameter_contents(v)?);
                        continue;
                    }
                };
                let parsed_value = value_to_parameter_contents(v)?;
                out.insert(key_str, parsed_value);
            }
            Ok(ParameterContents::Object(out))
        }

        Value::Sequence(seq) => {
            let mut vec = Vec::with_capacity(seq.len());
            for item in seq {
                vec.push(value_to_parameter_contents(item)?);
            }
            Ok(ParameterContents::Array(vec))
        }

        Value::String(s) => Ok(ParameterContents::LeafValue(SimpleValue::String(s))),

        Value::Number(n) => {
            // Preserve integer semantics when possible so IDs and counters are not
            // serialized as floating-point values in generated requests.
            if let Some(i) = n.as_i64() {
                return Ok(ParameterContents::LeafValue(SimpleValue::Number(
                    serde_json::Number::from(i),
                )));
            }
            if let Some(u) = n.as_u64() {
                return Ok(ParameterContents::LeafValue(SimpleValue::Number(
                    serde_json::Number::from(u),
                )));
            }

            let f = n
                .as_f64()
                .ok_or_else(|| -> serde_yaml::Error { Error::custom("invalid number") })?;
            let number = serde_json::Number::from_f64(f)
                .ok_or_else(|| -> serde_yaml::Error { Error::custom("invalid floating number") })?;
            Ok(ParameterContents::LeafValue(SimpleValue::Number(number)))
        }

        Value::Bool(b) => Ok(ParameterContents::LeafValue(SimpleValue::Bool(b))),
        Value::Null => Ok(ParameterContents::LeafValue(SimpleValue::Null)),
    }
}

// Implement Deserialize by first reading a serde_yaml::Value then converting.
impl<'de> Deserialize<'de> for ParameterContents {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = Value::deserialize(deserializer)?;
        value_to_parameter_contents(val)
            .map_err(|e| D::Error::custom(format!("Deserialization failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::{
        input::{OpenApiInput, parameter::SimpleValue},
        parameter_access::{
            ParameterAccess, ParameterAccessElement, ParameterAccessElements,
            RequestParameterAccess, ResponseParameterAccess,
        },
    };
    use libafl::inputs::Input;

    fn assert_generated_request_reference(input: &OpenApiInput) {
        assert_eq!(input.0.len(), 3);
        assert_eq!(input.0[1].path, "/avatars/credit-cards/{code}");
        let quality = input.0[1]
            .parameters
            .get(&("quality".to_string(), ParameterKind::Query));
        match quality {
            Some(ParameterContents::IReference(reference)) => {
                assert_eq!(reference.request_index, 0);
                assert_eq!(
                    reference.parameter_access,
                    ParameterAccess::Request(RequestParameterAccess::Query("quality".to_string()))
                );
            }
            other => panic!("unexpected quality parameter: {other:?}"),
        }
    }

    fn assert_generated_response_reference(input: &OpenApiInput) {
        assert_eq!(input.0.len(), 2);
        let Body::ApplicationJson(ParameterContents::Object(first_body)) = &input.0[0].body else {
            panic!("unexpected first request body: {:?}", input.0[0].body);
        };
        assert!(matches!(
            first_body.get("email"),
            Some(ParameterContents::LeafValue(SimpleValue::String(value))) if value == "null"
        ));
        let Body::ApplicationJson(ParameterContents::Object(second_body)) = &input.0[1].body else {
            panic!("unexpected second request body: {:?}", input.0[1].body);
        };
        match second_body.get("secret") {
            Some(ParameterContents::OReference(reference)) => {
                assert_eq!(reference.request_index, 0);
                assert_eq!(
                    reference.parameter_access,
                    ParameterAccess::Response(ResponseParameterAccess::Body(
                        ParameterAccessElements(vec![ParameterAccessElement::Name(
                            "secret".to_string()
                        )])
                    ))
                );
            }
            other => panic!("unexpected secret parameter: {other:?}"),
        }
    }

    #[test]
    fn generated_corpus_fixtures_preserve_references_on_round_trip() {
        for (filename, check) in [
            (
                "generated-request-reference.yaml",
                assert_generated_request_reference as fn(&OpenApiInput),
            ),
            (
                "generated-response-reference.yaml",
                assert_generated_response_reference as fn(&OpenApiInput),
            ),
        ] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/input/fixtures")
                .join(filename);
            let input = OpenApiInput::from_file(path).expect("parse generated corpus");
            check(&input);
            let output = tempfile::NamedTempFile::new().expect("create output file");
            input.to_file(output.path()).expect("serialize corpus");
            let round_trip =
                OpenApiInput::from_file(output.path()).expect("parse serialized corpus");
            check(&round_trip);
        }
    }

    #[test]
    fn corpus_raw_bytes_survive_round_trip() {
        let yaml = "- method: POST\n  path: /upload\n  body:\n    TextPlain: !RawBytes AAECA/8=\n";
        let input: OpenApiInput = serde_yaml::from_str(yaml).expect("parse corpus");
        let serialized = serde_yaml::to_string(&input).expect("serialize corpus");
        let round_trip: OpenApiInput =
            serde_yaml::from_str(&serialized).expect("parse serialized corpus");
        for parsed in [&input, &round_trip] {
            assert!(matches!(
                &parsed.0[0].body,
                Body::TextPlain(ParameterContents::Bytes(bytes)) if bytes == &[0, 1, 2, 3, 255]
            ));
        }
    }

    #[test]
    fn direct_string_body_serializes_without_nested_enum_error() {
        let input = OpenApiInput(vec![OpenApiRequest {
            method: Method::Post,
            path: "/customers/{customerId}/documents".to_string(),
            body: Body::ApplicationJson(ParameterContents::LeafValue(SimpleValue::String(
                "Offer_Letter".to_string(),
            ))),
            parameters: BTreeMap::new(),
        }]);

        let yaml = serde_yaml::to_string(&input).expect("failed to serialize OpenApiInput");

        assert!(yaml.contains("ApplicationJson"));
        assert!(yaml.contains("!String Offer_Letter"));

        let parsed: OpenApiInput = serde_yaml::from_str(&yaml).expect("failed to deserialize YAML");
        match &parsed.0[0].body {
            Body::ApplicationJson(ParameterContents::LeafValue(SimpleValue::String(value))) => {
                assert_eq!(value, "Offer_Letter");
            }
            other => panic!("unexpected body value: {other:?}"),
        }
    }

    #[test]
    fn tagged_body_yaml_still_deserializes() {
        let yaml = "- method: POST\n  path: /documents\n  body: !ApplicationJson\n    type: !String Offer_Letter\n";

        let parsed: OpenApiInput = serde_yaml::from_str(yaml).expect("failed to deserialize YAML");

        match &parsed.0[0].body {
            Body::ApplicationJson(ParameterContents::Object(map)) => match map.get("type") {
                Some(ParameterContents::LeafValue(SimpleValue::String(value))) => {
                    assert_eq!(value, "Offer_Letter");
                }
                other => panic!("unexpected type value: {other:?}"),
            },
            other => panic!("unexpected body value: {other:?}"),
        }
    }

    #[test]
    fn yaml_integer_stays_integer_number() {
        let parsed: ParameterContents = serde_yaml::from_str("42").expect("failed to parse YAML");

        match parsed {
            ParameterContents::LeafValue(SimpleValue::Number(n)) => {
                assert_eq!(n.as_i64(), Some(42));
                assert_eq!(n.as_u64(), Some(42));
            }
            other => panic!("unexpected parsed value: {other:?}"),
        }
    }

    #[test]
    fn yaml_float_stays_float_number() {
        let parsed: ParameterContents = serde_yaml::from_str("42.5").expect("failed to parse YAML");

        match parsed {
            ParameterContents::LeafValue(SimpleValue::Number(n)) => {
                assert_eq!(n.as_f64(), Some(42.5));
                assert_eq!(n.as_i64(), None);
            }
            other => panic!("unexpected parsed value: {other:?}"),
        }
    }

    #[test]
    fn yaml_mapping_preserves_integer_parameter_value() {
        let parsed: ParameterContents =
            serde_yaml::from_str("id: 123\nratio: 1.25\n").expect("failed to parse YAML");

        match parsed {
            ParameterContents::Object(map) => {
                match map.get("id") {
                    Some(ParameterContents::LeafValue(SimpleValue::Number(id))) => {
                        assert_eq!(id.as_i64(), Some(123));
                    }
                    other => panic!("unexpected id value: {other:?}"),
                }

                match map.get("ratio") {
                    Some(ParameterContents::LeafValue(SimpleValue::Number(ratio))) => {
                        assert_eq!(ratio.as_f64(), Some(1.25));
                    }
                    other => panic!("unexpected ratio value: {other:?}"),
                }
            }
            other => panic!("unexpected parsed value: {other:?}"),
        }
    }
}
