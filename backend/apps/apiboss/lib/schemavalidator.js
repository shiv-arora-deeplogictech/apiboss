/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Validates JSON against the OpenAPI schemas in conf/inputoutput.json, using Ajv.
 *
 * Two things differ from plain JSON schema
 *  1. Fields which are not in the schema are rejected, unless additionalProperties is set. An
 *     object with no properties defined accepts anything.
 *  2. Unknown keywords make the schema invalid, else a typo would silently turn a check off. The
 *     exceptions are the OpenAPI annotations below, and extensions which start with x-.
 */
const Ajv = require("ajv/dist/2019");   // this draft has unevaluatedProperties, which sees through allOf and $ref
const addFormats = require("ajv-formats");

const OPENAPI_ANNOTATIONS = ["components", "discriminator", "example", "externalDocs", "xml"];

const compiledSchemas = new WeakMap();  // the API's inputdata -> its compiled schemas, a changed API has a new inputdata

/** @return The JSON body's schema, for the given API's inputdata. Undefined if there is none. */
const getBodySchema = inputdata => inputdata?.requestBody?.content?.["application/json"]?.schema;

/** @return Why the body's schema can't be used. Undefined if it is valid. */
function findErrorInSchema(inputdata) {
    try {_compile(inputdata);} catch (err) {return err.message;}
}

/**
 * Validates the given body.
 * @param inputdata The API's inputdata, from conf/inputoutput.json
 * @param body The body
 * @param isURLQuery True if the body was decoded from the URL query, where name=123 is decoded as a number
 * @return The first mismatch between the body and the schema. Undefined if the body matches.
 * @throws If the schema itself is not valid
 */
function findSchemaError(inputdata, body, isURLQuery) {
    const validate = _getCompiled(inputdata, isURLQuery);
    const value = isURLQuery ? structuredClone(body) : body;    // Ajv converts the types in place
    if (!validate(value)) {
        const {instancePath, message, params} = validate.errors[0], field = params.unevaluatedProperty ?? params.additionalProperty;
        return `body${instancePath} ${message}${field !== undefined ? `, found ${field}` : ""}`;
    }
    if (isURLQuery) return _findBadConversion(body, value, "body");
}

function _getCompiled(inputdata, isURLQuery) {
    if (!compiledSchemas.has(inputdata)) compiledSchemas.set(inputdata, {});
    const compiled = compiledSchemas.get(inputdata), type = isURLQuery ? "query" : "json";
    if (!compiled[type]) compiled[type] = _compile(inputdata, isURLQuery);
    return compiled[type];
}

function _compile(inputdata, isURLQuery) {
    const bodySchema = getBodySchema(inputdata);
    if (!bodySchema || typeof bodySchema != "object" || Array.isArray(bodySchema)) throw new Error("schema must be an object");

    // refs such as #/components/schemas/User are resolved from the root of the schema
    const schema = structuredClone(inputdata.components ? {...bodySchema, components: inputdata.components} : bodySchema);
    const components = Object.values(schema.components?.schemas || {});

    const ajv = new Ajv({strictTypes: false, strictTuples: false, allowUnionTypes: true, coerceTypes: Boolean(isURLQuery), logger: false});
    addFormats(ajv); ajv.addVocabulary([...OPENAPI_ANNOTATIONS, ..._findExtensions(schema)]);

    for (const component of components) _adaptOpenAPI(component, schema, false);
    _adaptOpenAPI(schema, schema, true);
    for (const component of components) ajv.validateSchema(component, true);  // compile checks only the root
    return ajv.compile(schema);
}

/** @return The names of all x- extensions used in the schema */
function _findExtensions(schema, found = new Set()) {
    if (schema && typeof schema == "object") for (const [key, value] of Object.entries(schema)) {
        if (key.startsWith("x-")) found.add(key); _findExtensions(value, found); }
    return found;
}

/**
 * Changes the schema in place, so Ajv rejects unknown fields, and accepts nullable without a type.
 * @param schema The schema to change
 * @param root The root schema, to resolve refs
 * @param isWholeValue False if this schema describes only a part of a value, eg inside an allOf. Such a
 *                     schema can't reject unknown fields, as they may be in the other parts.
 */
function _adaptOpenAPI(schema, root, isWholeValue) {
    if (!schema || typeof schema != "object") return;

    const wholeValues = [...Object.values(schema.properties || {}), ...Object.values(schema.patternProperties || {}),
        ...[schema.items].flat(), schema.additionalProperties];
    for (const subschema of wholeValues) _adaptOpenAPI(subschema, root, true);
    for (const subschema of [..._getAlternatives(schema), schema.then, schema.else]) _adaptOpenAPI(subschema, root, false);

    if ("nullable" in schema && !schema.type) {   // Ajv needs a type with nullable, OpenAPI tools leave it out next to a $ref or allOf
        const {nullable, components, ...rest} = schema;
        for (const key of Object.keys(rest)) delete schema[key];
        delete schema.nullable; schema.anyOf = nullable ? [{type: "null"}, rest] : [rest];
    }

    if (isWholeValue && schema.additionalProperties === undefined && schema.unevaluatedProperties === undefined &&
        _hasProperties(schema, root)) schema.unevaluatedProperties = false;
}

const _getAlternatives = schema => ["allOf", "anyOf", "oneOf"].flatMap(key => Array.isArray(schema[key]) ? schema[key] : []);

function _hasProperties(schema, root, visited = new Set()) {
    if (!schema || typeof schema != "object" || visited.has(schema)) return false; visited.add(schema);
    if (Object.keys(schema.properties || {}).length) return true;
    if (schema.$ref && _hasProperties(_resolveRef(schema.$ref, root), root, visited)) return true;
    return _getAlternatives(schema).some(subschema => _hasProperties(subschema, root, visited));
}

const _resolveRef = (ref, root) => String(ref).split("/").slice(1).reduce((value, key) =>
    value?.[decodeURIComponent(key).replace(/~1/g, "/").replace(/~0/g, "~")], root);

/** Ajv also converts to other types, eg true to 1. Only a number or a boolean which should be a string is a side effect of the URL decoding. */
function _findBadConversion(before, after, path) {
    if (before && typeof before == "object" && after && typeof after == "object") {
        for (const key of Object.keys(before)) {
            const error = _findBadConversion(before[key], after[key], `${path}/${key}`); if (error) return error; }
    } else if (before !== after && !(["number", "boolean"].includes(typeof before) && typeof after == "string"))
        return `${path} must be ${typeof after}`;
}

module.exports = {getBodySchema, findErrorInSchema, findSchemaError};
