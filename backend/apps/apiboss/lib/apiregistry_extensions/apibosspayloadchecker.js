/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Checks the payload of the APIs APIBoss proxies, before it reaches the backend.
 *  1. SQL injection - every key and value in the body, and the URL query.
 *  2. Schema - the body must match the input schema in conf/inputoutput.json. Fields which
 *     are not in the schema are rejected, unless additionalProperties is true. An object with
 *     no properties defined accepts anything. Keywords supported: type, properties, required,
 *     additionalProperties and items.
 */
const fs = require("fs");
const APPCONSTANTS = require(`${__dirname}/../constants.js`);

const INPUTOUTPUT_DISTM_KEY = "__org_monkshu_apiboss_inputoutput";

// ponytail: pattern based, so it can miss exotic payloads or flag text which quotes real SQL. The backend
// must still use parameterized queries. Move to a real SQL tokenizer (eg libinjection) if this isn't enough.
const SQL_INJECTION_PATTERNS = [
    /['"`][\s)]*(?:(?:or|and|xor)\b|\|\||&&)[\s(]*(?:not\b[\s(]*)?['"`]?[\w.]+['"`]?\s*(?:[=<>]|!=|\()/i,   // ' or a=, ' and substring(
    /['"`][\s)]*(?:(?:or|and|xor)\b|\|\||&&)[\s(]*(?:not\b[\s(]*)?(?:['"`]\w*['"`]|\d+)\s*(?:like|between|in|is)\b/i,  // ' or 'a' like
    /['"`][\s)]*(?:(?:or|and|xor)\b|\|\||&&)[\s(]*(?:true|\d+)\s*(?:--|#|;|$)/i,    // ' or 1 --
    /\b(?:or|and|xor)\b[\s(]*(?:not\b[\s(]*)?(['"`]?)(\w+)\1\s*(?:=|<=>|like\b)[\s(]*['"`]?\2\b/i,  // or 1=1, or 'a'='a
    /\b(?:or|and|xor)\b[\s(]*\d+\s*(?:[=<>]|!=)+\s*\d+/i,   // or 2>1
    /'[\s)]*;?\s*(?:--|#|\/\*)/, /"[\s)]*;?\s*(?:--|#)[\s-]*$/,     // admin'--
    /\bunion\b\s*(?:all\b|distinct\b)?[\s(]*select\b/i,
    /\bselect\s+(?:\*|@@|[\w.]+\()/i, /[;(]\s*select\b.{1,200}?\bfrom\b/i,
    /\bselect\s+[\w.`"]+(?:\s*,\s*[\w.`"]+){0,50}\s+from\s+[\w.`"]+\s*(?:where\b|;|--)/i,
    /\b(?:drop|truncate|alter|create)\s+(?:table|database|schema)\s+\S/i,
    /\binsert\s+into\s+\S+\s*(?:\(|values\b|select\b)/i, /\bdelete\s+from\s+\S+\s*(?:where\b|;|--|$)/i,
    /\bupdate\s+\S+\s+set\s+\S+\s*=/i,
    /\b(?:sleep|pg_sleep)\s*\(\s*[\d.]+\s*\)/i, /\bbenchmark\s*\(\s*\d+\s*,/i, /\bwaitfor\s+(?:delay|time)\s*'/i,
    /\b(?:extractvalue|updatexml|load_file)\s*\(/i, /\bxp_cmdshell\b/i, /\binto\s+(?:outfile|dumpfile)\b/i,
    /\binformation_schema\s*\.|\bsqlite_master\b/i
];

function initSync(_apiregistry) {
    const confFile = `${APPCONSTANTS.CONF_DIR}/inputoutput.json`;
    if (!CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY)) CLUSTER_MEMORY.set(INPUTOUTPUT_DISTM_KEY, 
        fs.existsSync(confFile) ? JSON.parse(fs.readFileSync(confFile, "utf8")) : {});
}

function checkSecurity(apiregentry, url, req, _headers, _servObject, reason) {
    if (reason._monkshu_early_check) return true;   // the body hasn't arrived yet
    if (!apiregentry.query.url) return true;    // not an API we proxy

    const reject = why => {reason.reason = `${why}, URL ${url}`; reason.code = 403; return false;}
    try {
        const {body, raw} = _parseBody(req.data);
        const sqlInjection = findSQLInjection([body, raw, [...new URL(url).searchParams]]);
        if (sqlInjection) return reject(`SQL injection blocked, found in: ${JSON.stringify(sqlInjection.substring(0, 200))}`);

        if (apiregentry.query.notRESTAPI) return true;  // the schemas describe JSON only
        const schema = CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY)?.[APIREGISTRY.getAPIConf(url).route]
            ?.inputdata?.requestBody?.content?.["application/json"]?.schema;
        const schemaError = schema && findSchemaError(schema, body === undefined ? {} : body, "body", apiregentry.query.get);
        return schemaError ? reject(`Schema check failed, ${schemaError}`) : true;
    } catch (err) { return reject(`Payload check failed, ${err}`); }    // eg nested too deep, never let it through
}

/** The body is only decoded for some content types, so decode it here if needed, else it would skip the checks */
function _parseBody(data) {
    if (!(Buffer.isBuffer(data) || typeof data == "string")) return {body: data};
    const raw = data.toString("utf8");
    try {return {body: JSON.parse(raw), raw};} catch (err) {return {body: raw};}
}

/** @return The first string, in the keys or values of the given data, with SQL injection. Undefined if none. */
function findSQLInjection(data) {
    if (typeof data == "string") return [data, _decode(data)].some(text => {
        const sql = _normalize(text); return SQL_INJECTION_PATTERNS.some(pattern => pattern.test(sql)); }) ? data : undefined;
    if (data && typeof data == "object") for (const [key, value] of Object.entries(data)) {
        const found = findSQLInjection(key) ?? findSQLInjection(value); if (found !== undefined) return found;
    }
}

/** Undoes URL (upto twice) and HTML / XML encoding */
function _decode(text) {
    const decodeURL = encoded => encoded.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    return decodeURL(decodeURL(text.replace(/\+/g, " "))).replace(/&#x0*([0-9a-f]{1,2});/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
        .replace(/&#0*(\d{1,3});/g, (_, code) => String.fromCharCode(code)).replace(/&apos;/gi, "'").replace(/&quot;/gi, '"')
        .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">");
}

/** Removes the tricks used to hide SQL - full width characters, inline comments and odd whitespace */
function _normalize(text) {
    let sql = text.normalize("NFKC").replace(/\/\*!\d*/g, " "), start, end; const parts = [];
    while ((start = sql.indexOf("/*")) != -1 && (end = sql.indexOf("*/", start+2)) != -1) {
        parts.push(sql.substring(0, start)); sql = sql.substring(end+2); }
    return [...parts, sql].join(" ").replace(/\*\//g, " ").replace(/[\s\0]+/g, " ");
}

/** @return The first mismatch between the value and the schema. Undefined if the value matches. */
function findSchemaError(schema, value, path, isURLQuery) {
    const type = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
    const typeMatches = !schema.type || schema.type == type || (schema.type == "integer" && Number.isInteger(value)) ||
        (isURLQuery && schema.type == "string" && ["number", "boolean"].includes(type));    // name=123 is decoded as a number
    if (!typeMatches) return `${path} must be ${schema.type}, got ${type}`;

    if (type == "array" && schema.items) for (const [i, item] of value.entries()) {
        const error = findSchemaError(schema.items, item, `${path}[${i}]`, isURLQuery); if (error) return error; }

    if (type == "object") {
        const properties = schema.properties || {}, allowsAny = schema.additionalProperties ?? !Object.keys(properties).length;
        for (const key of schema.required || []) if (!Object.hasOwn(value, key)) return `${path}.${key} is required`;
        for (const key of Object.keys(value)) {
            if (!Object.hasOwn(properties, key)) { if (allowsAny) continue; else return `${path}.${key} is not in the schema`; }
            const error = findSchemaError(properties[key], value[key], `${path}.${key}`, isURLQuery); if (error) return error;
        }
    }
}

module.exports = {initSync, checkSecurity, findSQLInjection, findSchemaError};
