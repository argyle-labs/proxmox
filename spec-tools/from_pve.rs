use anyhow::{Context, Result};
use indexmap::IndexMap;
use openapiv3::{
    ArrayType, BooleanType, IntegerType, MediaType, NumberType, ObjectType, OpenAPI, Operation,
    Parameter, ParameterData, ParameterSchemaOrContent, PathItem, Paths, QueryStyle, ReferenceOr,
    RequestBody, Response, Responses, Schema, SchemaData, SchemaKind, StatusCode, StringType, Type,
    VariantOrUnknownOrEmpty,
};
use plugin_toolkit::prelude::orca;
use std::collections::{BTreeMap, BTreeSet};

pub fn parse_str(raw: &str) -> Result<OpenAPI> {
    let json = strip_apidoc_prefix(raw);
    let tree: Vec<PveNode> =
        serde_json::from_str(json).context("pve apidoc: parse top-level array")?;
    let mut spec = OpenAPI {
        openapi: "3.0.3".to_string(),
        info: openapiv3::Info {
            title: "Proxmox VE API".to_string(),
            version: "8".to_string(),
            description: Some("Generated from Proxmox apidoc.js by openapi::from_pve.".to_string()),
            ..Default::default()
        },
        paths: Paths::default(),
        ..Default::default()
    };
    let mut flat: BTreeMap<String, BTreeMap<String, PveMethod>> = BTreeMap::new();
    for node in &tree {
        flatten(node, "", &mut flat);
    }
    for (path, methods) in flat {
        let mut item = PathItem::default();
        for (method_upper, m) in methods {
            let op = build_operation(&path, &method_upper, &m);
            assign_op(&mut item, &method_upper, op);
        }
        spec.paths.paths.insert(path, ReferenceOr::Item(item));
    }
    Ok(spec)
}

pub fn strip_apidoc_prefix(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let Some(start) = bytes.iter().position(|&b| b == b'[') else {
        return raw;
    };
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escape = false;
    let mut end = start;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    &raw[start..end]
}

#[orca::object(deserialize_only, no_schema, verbatim)]
struct PveNode {
    path: String,
    #[orca(default)]
    info: BTreeMap<String, PveMethod>,
    #[orca(default)]
    children: Vec<PveNode>,
}

#[orca::object(deserialize_only, no_schema, verbatim)]
struct PveMethod {
    #[orca(default)]
    name: Option<String>,
    #[orca(default)]
    description: Option<String>,
    #[orca(default)]
    parameters: Option<PveSchema>,
    #[orca(default)]
    returns: Option<PveSchema>,
}

#[orca::object(default, deserialize_only, no_schema, verbatim)]
struct PveSchema {
    #[orca(default, rename = "type")]
    ty: Option<PveType>,
    #[orca(default)]
    description: Option<String>,
    #[orca(default)]
    optional: Option<PveFlag>,
    #[orca(default)]
    format: Option<PveFormat>,
    #[orca(default)]
    items: Option<Box<PveSchema>>,
    #[orca(default)]
    properties: Option<BTreeMap<String, PveSchema>>,
    #[orca(default, rename = "enum")]
    enum_values: Option<PveEnumValues>,
    #[orca(default)]
    minimum: Option<PveNumber>,
    #[orca(default)]
    maximum: Option<PveNumber>,
    #[orca(default, rename = "minLength")]
    min_length: Option<PveNumber>,
    #[orca(default, rename = "maxLength")]
    max_length: Option<PveNumber>,
    #[orca(default)]
    pattern: Option<String>,
}

#[orca::object(deserialize_only, no_schema, verbatim)]
#[orca(untagged)]
enum PveType {
    Single(String),
    Multi(Vec<String>),
}

#[orca::object(deserialize_only, no_schema, verbatim)]
#[orca(untagged)]
enum PveFlag {
    Int(u8),
    Str(String),
}

impl PveFlag {
    fn is_set(&self) -> bool {
        match self {
            PveFlag::Int(n) => *n != 0,
            PveFlag::Str(s) => s != "0" && !s.is_empty(),
        }
    }
}

#[orca::object(deserialize_only, no_schema, verbatim)]
#[orca(untagged)]
enum PveNumber {
    Int(i64),
    Float(f64),
    Str(String),
}

impl PveNumber {
    fn as_f64(&self) -> Option<f64> {
        match self {
            PveNumber::Int(n) => Some(*n as f64),
            PveNumber::Float(f) => Some(*f),
            PveNumber::Str(s) => s.parse().ok(),
        }
    }
    fn as_i64(&self) -> Option<i64> {
        self.as_f64().map(|f| f as i64)
    }
    fn as_usize(&self) -> Option<usize> {
        self.as_i64().and_then(|n| usize::try_from(n).ok())
    }
}

#[orca::object(deserialize_only, no_schema, verbatim)]
#[orca(untagged)]
enum PveFormat {
    Str(String),
    Compound(serde::de::IgnoredAny),
}

impl PveSchema {
    fn format_str(&self) -> Option<&str> {
        match &self.format {
            Some(PveFormat::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn string_enum(&self) -> Vec<String> {
        match &self.enum_values {
            Some(PveEnumValues::Strings(v)) => v.clone(),
            _ => Vec::new(),
        }
    }
}

#[orca::object(deserialize_only, no_schema, verbatim)]
#[orca(untagged)]
enum PveEnumValues {
    Strings(Vec<String>),
    Other(serde::de::IgnoredAny),
}

impl PveType {
    fn primary(&self) -> &str {
        match self {
            PveType::Single(s) => s,
            PveType::Multi(v) => v.first().map(|s| s.as_str()).unwrap_or(""),
        }
    }
}

fn flatten(node: &PveNode, parent: &str, out: &mut BTreeMap<String, BTreeMap<String, PveMethod>>) {
    let path = join_path(parent, &node.path);
    if !node.info.is_empty() {
        out.entry(path.clone()).or_default().extend(
            node.info
                .iter()
                .map(|(k, v)| (k.to_ascii_uppercase(), v.clone())),
        );
    }
    for child in &node.children {
        flatten(child, &path, out);
    }
}

fn join_path(parent: &str, node_path: &str) -> String {
    if node_path.starts_with('/') && (parent.is_empty() || node_path.starts_with(parent)) {
        node_path.to_string()
    } else if node_path.starts_with('/') {
        format!("{parent}{node_path}")
    } else {
        format!("{parent}/{node_path}")
    }
}

fn build_operation(path: &str, method_upper: &str, m: &PveMethod) -> Operation {
    let path_param_names = extract_path_params(path);
    let mut parameters: Vec<ReferenceOr<Parameter>> = Vec::new();
    let mut body_props: BTreeMap<String, PveSchema> = BTreeMap::new();
    let mut body_required: BTreeSet<String> = BTreeSet::new();

    if let Some(params) = &m.parameters
        && let Some(props) = &params.properties
    {
        for (name, schema) in props {
            let required = !schema.optional.as_ref().is_some_and(PveFlag::is_set);
            if path_param_names.contains(name.as_str()) {
                parameters.push(ReferenceOr::Item(Parameter::Path {
                    parameter_data: pve_to_parameter_data(name, schema, true),
                    style: openapiv3::PathStyle::Simple,
                }));
            } else if is_body_method(method_upper) {
                if required {
                    body_required.insert(name.clone());
                }
                body_props.insert(name.clone(), schema.clone());
            } else {
                parameters.push(ReferenceOr::Item(Parameter::Query {
                    parameter_data: pve_to_parameter_data(name, schema, required),
                    allow_reserved: false,
                    style: QueryStyle::Form,
                    allow_empty_value: None,
                }));
            }
        }
    }

    let request_body = if body_props.is_empty() {
        None
    } else {
        let schema = build_object_schema(&body_props, &body_required);
        let mut content = IndexMap::new();
        content.insert(
            "application/json".to_string(),
            MediaType {
                schema: Some(ReferenceOr::Item(schema)),
                ..Default::default()
            },
        );
        Some(ReferenceOr::Item(RequestBody {
            content,
            required: !body_required.is_empty(),
            ..Default::default()
        }))
    };

    let relax_response_enums = matches!(path, "/cluster/ha/status/current");
    let coerce_int_fields: &[&str] = match path {
        "/nodes/{node}/apt/repositories" => &["index"],
        _ => &[],
    };
    let responses = build_responses(m.returns.as_ref(), relax_response_enums, coerce_int_fields);

    Operation {
        operation_id: Some(synth_operation_id(method_upper, path, m.name.as_deref())),
        summary: m.description.clone(),
        description: m.description.clone(),
        parameters,
        request_body,
        responses,
        ..Default::default()
    }
}

fn sanitize_pattern(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    let bytes = pat.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"(?^" {
            out.push_str("(?");
            i += 3;
            while i < bytes.len() && bytes[i] != b':' && bytes[i] != b')' {
                i += 1;
            }
        } else if i + 2 < bytes.len() && &bytes[i..i + 3] == b"(?>" {
            out.push_str("(?:");
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn is_body_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH")
}

fn extract_path_params(path: &str) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    let mut s = path;
    while let Some(open) = s.find('{') {
        let rest = &s[open + 1..];
        if let Some(close) = rest.find('}') {
            out.insert(&rest[..close]);
            s = &rest[close + 1..];
        } else {
            break;
        }
    }
    out
}

fn synth_operation_id(method: &str, path: &str, name: Option<&str>) -> String {
    let base = name.unwrap_or("op");
    let path_slug: String = path
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' => c,
            _ => '_',
        })
        .collect();
    let slug = path_slug.trim_matches('_').to_string();
    format!("{}_{}_{}", method.to_ascii_lowercase(), base, slug)
}

fn assign_op(item: &mut PathItem, method_upper: &str, op: Operation) {
    match method_upper {
        "GET" => item.get = Some(op),
        "POST" => item.post = Some(op),
        "PUT" => item.put = Some(op),
        "DELETE" => item.delete = Some(op),
        "PATCH" => item.patch = Some(op),
        "OPTIONS" => item.options = Some(op),
        "HEAD" => item.head = Some(op),
        _ => {} // unknown, drop
    }
}

fn pve_to_parameter_data(name: &str, schema: &PveSchema, required: bool) -> ParameterData {
    ParameterData {
        name: name.to_string(),
        description: schema.description.clone(),
        required,
        deprecated: None,
        format: ParameterSchemaOrContent::Schema(ReferenceOr::Item(pve_to_schema(schema))),
        example: None,
        examples: Default::default(),
        explode: None,
        extensions: Default::default(),
    }
}

fn pve_to_schema(s: &PveSchema) -> Schema {
    let data = SchemaData {
        description: s.description.clone(),
        ..Default::default()
    };
    let effective_ty = match s.ty.as_ref().map(PveType::primary).unwrap_or("") {
        "" if s.properties.is_some() => "object",
        "" if s.items.is_some() => "array",
        "" => "string",
        other => other,
    };
    let kind = match effective_ty {
        "string" => SchemaKind::Type(Type::String(StringType {
            format: match s.format_str() {
                Some(f) => VariantOrUnknownOrEmpty::Unknown(f.to_string()),
                None => VariantOrUnknownOrEmpty::Empty,
            },
            pattern: s.pattern.as_deref().map(sanitize_pattern),
            enumeration: s.string_enum().into_iter().map(Some).collect(),
            min_length: s.min_length.as_ref().and_then(PveNumber::as_usize),
            max_length: s.max_length.as_ref().and_then(PveNumber::as_usize),
        })),
        "integer" => SchemaKind::Type(Type::Integer(IntegerType {
            minimum: s.minimum.as_ref().and_then(PveNumber::as_i64),
            maximum: s.maximum.as_ref().and_then(PveNumber::as_i64),
            ..Default::default()
        })),
        "number" => SchemaKind::Type(Type::Number(NumberType {
            minimum: s.minimum.as_ref().and_then(PveNumber::as_f64),
            maximum: s.maximum.as_ref().and_then(PveNumber::as_f64),
            ..Default::default()
        })),
        "boolean" => SchemaKind::Type(Type::Boolean(BooleanType::default())),
        "array" => SchemaKind::Type(Type::Array(ArrayType {
            items: s
                .items
                .as_ref()
                .map(|inner| ReferenceOr::Item(Box::new(pve_to_schema(inner)))),
            min_items: None,
            max_items: None,
            unique_items: false,
        })),
        "object" => {
            let mut properties: IndexMap<String, ReferenceOr<Box<Schema>>> = IndexMap::new();
            let mut required: Vec<String> = Vec::new();
            if let Some(props) = &s.properties {
                for (name, schema) in props {
                    let observed_optional = matches!(name.as_str(), "mounted" | "osdid-list");
                    let mut prop = pve_to_schema(schema);
                    if observed_optional {
                        prop.schema_data.nullable = true;
                    }
                    properties.insert(name.clone(), ReferenceOr::Item(Box::new(prop)));
                    if !observed_optional && !schema.optional.as_ref().is_some_and(PveFlag::is_set)
                    {
                        required.push(name.clone());
                    }
                }
            }
            SchemaKind::Type(Type::Object(ObjectType {
                properties,
                required,
                additional_properties: None,
                min_properties: None,
                max_properties: None,
            }))
        }
        _ => SchemaKind::Type(Type::String(StringType::default())),
    };
    Schema {
        schema_data: data,
        schema_kind: kind,
    }
}

fn build_object_schema(props: &BTreeMap<String, PveSchema>, required: &BTreeSet<String>) -> Schema {
    let mut properties: IndexMap<String, ReferenceOr<Box<Schema>>> = IndexMap::new();
    for (name, schema) in props {
        properties.insert(
            name.clone(),
            ReferenceOr::Item(Box::new(pve_to_schema(schema))),
        );
    }
    Schema {
        schema_data: SchemaData::default(),
        schema_kind: SchemaKind::Type(Type::Object(ObjectType {
            properties,
            required: required.iter().cloned().collect(),
            additional_properties: None,
            min_properties: None,
            max_properties: None,
        })),
    }
}

fn strip_response_enums(schema: &mut Schema) {
    match &mut schema.schema_kind {
        SchemaKind::Type(Type::String(s)) => s.enumeration.clear(),
        SchemaKind::Type(Type::Object(o)) => {
            for prop in o.properties.values_mut() {
                if let ReferenceOr::Item(inner) = prop {
                    strip_response_enums(inner);
                }
            }
        }
        SchemaKind::Type(Type::Array(a)) => {
            if let Some(ReferenceOr::Item(items)) = a.items.as_mut() {
                strip_response_enums(items);
            }
        }
        _ => {}
    }
}

fn coerce_response_int_fields(schema: &mut Schema, fields: &[&str]) {
    match &mut schema.schema_kind {
        SchemaKind::Type(Type::Object(o)) => {
            for (name, prop) in o.properties.iter_mut() {
                if let ReferenceOr::Item(inner) = prop {
                    if fields.contains(&name.as_str())
                        && matches!(inner.schema_kind, SchemaKind::Type(Type::String(_)))
                    {
                        inner.schema_kind = SchemaKind::Type(Type::Integer(IntegerType::default()));
                    } else {
                        coerce_response_int_fields(inner, fields);
                    }
                }
            }
        }
        SchemaKind::Type(Type::Array(a)) => {
            if let Some(ReferenceOr::Item(items)) = a.items.as_mut() {
                coerce_response_int_fields(items, fields);
            }
        }
        _ => {}
    }
}

fn build_responses(
    returns: Option<&PveSchema>,
    relax_enums: bool,
    coerce_int_fields: &[&str],
) -> Responses {
    let mut responses = Responses::default();
    let mut schema = returns.map(pve_to_schema).unwrap_or_else(|| Schema {
        schema_data: SchemaData::default(),
        schema_kind: SchemaKind::Type(Type::Object(ObjectType::default())),
    });
    if relax_enums {
        strip_response_enums(&mut schema);
    }
    if !coerce_int_fields.is_empty() {
        coerce_response_int_fields(&mut schema, coerce_int_fields);
    }
    let mut content = IndexMap::new();
    content.insert(
        "application/json".to_string(),
        MediaType {
            schema: Some(ReferenceOr::Item(schema)),
            ..Default::default()
        },
    );
    responses.responses.insert(
        StatusCode::Code(200),
        ReferenceOr::Item(Response {
            description: "OK".to_string(),
            content,
            ..Default::default()
        }),
    );
    responses
}
