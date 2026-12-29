//! Validate scalar URL parameters using the same constraints as the published API.
//! Index the schema once so requests only traverse their own path and parameters.
use crate::{Req, Value, json};
use std::{borrow::Cow, collections::HashMap, sync::LazyLock};

#[derive(Default)]
struct Route {
    children: HashMap<String, Route>,
    methods: HashMap<String, Vec<Parameter>>,
}

struct Parameter {
    name: String,
    segment: Option<usize>,
    required: bool,
    schema: Value,
}

static API: LazyLock<Route> = LazyLock::new(|| {
    let spec: Value = serde_json::from_str(include_str!("../assets/openapi.json"))
        .expect("bundled OpenAPI document");
    let mut root = Route::default();
    for (path, methods) in spec["paths"].as_object().unwrap() {
        let Some(route) = path.strip_prefix("/v1/") else {
            continue;
        };
        let mut node = &mut root;
        let mut indices = HashMap::new();
        for (index, part) in route.split('/').enumerate() {
            let key = if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
                indices.insert(name, index);
                if name == "path" { "**" } else { "*" }
            } else {
                part
            };
            node = node.children.entry(key.into()).or_default();
        }
        for (method, operation) in methods.as_object().unwrap() {
            let mut fields = Vec::new();
            for param in operation["parameters"].as_array().into_iter().flatten() {
                let name = param["name"].as_str().unwrap();
                let segment = match param["in"].as_str() {
                    Some("path") => Some(indices[name]),
                    Some("query") => None,
                    _ => continue,
                };
                let schema = &param["schema"];
                let schema = schema.get("anyOf").map_or(schema, |types| &types[0]);
                if schema["type"] == "string"
                    && schema["maxLength"].is_null()
                    && (segment.is_some() || param["required"] != true)
                {
                    continue;
                }
                fields.push(Parameter {
                    name: name.to_owned(),
                    segment,
                    required: param["required"] == true,
                    schema: schema.clone(),
                });
            }
            if !fields.is_empty() {
                node.methods.insert(method.to_ascii_uppercase(), fields);
            }
        }
    }
    root
});

pub fn validate(r: &mut Req, path: &mut [String]) -> Option<Value> {
    let mut node = &*API;
    for part in path.iter() {
        if let Some(rest) = node.children.get("**") {
            node = rest;
            break;
        }
        node = node.children.get(part).or_else(|| node.children.get("*"))?;
    }
    let fields = node.methods.get(&r.method)?;
    let mut errors = Vec::new();
    for field in fields {
        let value = match field.segment {
            Some(index) => path.get_mut(index),
            None => r
                .query
                .iter_mut()
                .rev()
                .find(|(k, _)| k == &field.name)
                .map(|(_, v)| v),
        };
        match value {
            Some(v) => {
                if let Err(e) = field.check(v) {
                    errors.push(e);
                }
            }
            None if field.required => {
                errors.push(field.issue(Value::Null, "missing", "Field required"))
            }
            _ => {}
        }
    }
    (!errors.is_empty()).then(|| json!({"detail":errors}))
}

fn normalized(input: &str) -> Cow<'_, str> {
    let value = input.trim();
    if value.contains('_')
        && value.bytes().enumerate().all(|(i, b)| {
            b != b'_'
                || i > 0
                    && value.as_bytes()[i - 1].is_ascii_digit()
                    && value.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit)
        })
    {
        return Cow::Owned(value.replace('_', ""));
    }
    Cow::Borrowed(value)
}

impl Parameter {
    fn issue(&self, input: impl Into<Value>, code: &str, message: impl Into<String>) -> Value {
        let source = if self.segment.is_some() {
            "path"
        } else {
            "query"
        };
        json!({"type":code, "loc":[source,&self.name], "msg":message.into(), "input":input.into()})
    }

    fn check(&self, raw: &mut String) -> Result<(), Value> {
        match self.schema["type"].as_str() {
            Some("boolean") => {
                let input = raw.as_str();
                if matches!(input, "true" | "false" | "1" | "0") {
                    return Ok(());
                }
                let canonical = match input.to_ascii_lowercase().as_str() {
                    "true" | "t" | "yes" | "on" | "y" => "true",
                    "false" | "f" | "no" | "off" | "n" => "false",
                    _ => {
                        return Err(self.issue(
                            input,
                            "bool_parsing",
                            "Input should be a valid boolean, unable to interpret input",
                        ));
                    }
                };
                *raw = canonical.into();
            }
            Some("integer") => {
                // Accept integral decimals and digit separators as the Python parser does.
                let value = normalized(raw);
                let whole = value
                    .split_once('.')
                    .and_then(|(whole, fraction)| {
                        (!fraction.is_empty() && fraction.bytes().all(|b| b == b'0'))
                            .then_some(whole)
                    })
                    .unwrap_or(&value);
                let n = whole.parse::<i128>().map_err(|_| {
                    self.issue(
                        raw.as_str(),
                        "int_parsing",
                        "Input should be a valid integer, unable to parse string as an integer",
                    )
                })?;
                if let Some(max) = self.schema["exclusiveMaximum"].as_u64()
                    && n >= i128::from(max)
                {
                    let mut error = self.issue(
                        raw.as_str(),
                        "less_than",
                        format!("Input should be less than {max}"),
                    );
                    error["ctx"] = json!({"lt":max});
                    return Err(error);
                }
                self.bounds(raw, n as f64)?;
                if whole != raw {
                    *raw = n.to_string();
                }
            }
            Some("number") => {
                let value = normalized(raw);
                let n = value.parse::<f64>().map_err(|_| {
                    self.issue(
                        raw.as_str(),
                        "float_parsing",
                        "Input should be a valid number, unable to parse string as a number",
                    )
                })?;
                self.bounds(raw, n)?;
                if value != raw.as_str() {
                    *raw = value.into_owned();
                }
            }
            Some("string") => {
                if let Some(max) = self.schema["maxLength"].as_u64()
                    && raw.chars().count() > max as usize
                {
                    let mut error = self.issue(
                        raw.as_str(),
                        "string_too_long",
                        format!("String should have at most {max} characters"),
                    );
                    error["ctx"] = json!({"max_length":max});
                    return Err(error);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn bounds(&self, input: &str, n: f64) -> Result<(), Value> {
        for (key, code, ctx, word) in [
            ("maximum", "less_than_equal", "le", "less"),
            ("minimum", "greater_than_equal", "ge", "greater"),
        ] {
            let Some(bound) = self.schema[key].as_f64() else {
                continue;
            };
            let valid = if key == "maximum" {
                n <= bound
            } else {
                n >= bound
            };
            if valid {
                continue;
            }
            let mut error = self.issue(
                input,
                code,
                format!("Input should be {word} than or equal to {bound}"),
            );
            let context = if self.schema["type"] == "number" {
                json!(bound)
            } else {
                self.schema[key].clone()
            };
            error["ctx"] = json!({(ctx):context});
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(method: &str, query: &str) -> Req {
        Req {
            method: method.into(),
            query: url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect(),
            ..Default::default()
        }
    }

    fn check(r: &mut Req, path: &str) -> Option<Value> {
        let mut parts = path.split('/').map(str::to_owned).collect::<Vec<_>>();
        validate(r, &mut parts)
    }

    #[test]
    fn issues_follow_declaration_order_and_preserve_raw_inputs() {
        let mut req = input("GET", "top_level=maybe&after=-3&limit=501&wait=slow");
        let errors = check(&mut req, "channels/bad/messages").unwrap();
        let list = errors["detail"].as_array().unwrap();
        assert_eq!(list.len(), 5);
        assert_eq!(
            list[0],
            json!({"loc":["path","channel_id"],"type":"int_parsing","input":"bad","msg":"Input should be a valid integer, unable to parse string as an integer"})
        );
        assert_eq!(
            list[1],
            json!({"loc":["query","after"],"type":"greater_than_equal","input":"-3","msg":"Input should be greater than or equal to 0","ctx":{"ge":0}})
        );
        assert_eq!(list[2]["ctx"], json!({"le":500}));
        assert_eq!(list[3]["type"], "float_parsing");
        assert_eq!(list[4]["type"], "bool_parsing");
    }

    #[test]
    fn canonical_values_are_available_to_downstream_handlers() {
        let mut req = input("GET", "top_level=Y&limit=bad&limit=1_0.00&wait=%201.2%20");
        assert_eq!(check(&mut req, "channels/1/messages"), None);
        assert!(req.flag("top_level"));
        assert_eq!(req.int("limit", 0).unwrap(), 10);
        assert_eq!(req.q("wait"), Some("1.2"));
        assert_eq!(
            check(
                &mut input("GET", "before=9223372036854775808"),
                "me/threads"
            )
            .unwrap()["detail"][0]["type"],
            "less_than"
        );
    }

    #[test]
    fn validation_is_method_specific_and_matches_nested_storage_paths() {
        assert_eq!(
            check(&mut input("POST", "limit=0"), "channels/1/messages"),
            None
        );
        assert_eq!(
            check(&mut input("GET", "limit=0"), "channels/1/unknown"),
            None
        );
        assert_eq!(
            check(&mut input("GET", "info=bad"), "storage/user/dir/file.txt").unwrap()["detail"][0]
                ["type"],
            "bool_parsing"
        );
        assert_eq!(
            check(&mut input("GET", ""), "channels/1/thread-subscriptions").unwrap()["detail"][0]["type"],
            "missing"
        );
    }
}
