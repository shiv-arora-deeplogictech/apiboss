/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Checks the payload of the APIs APIBoss proxies, before it reaches the backend.
 *  1. SQL injection - every key and value in the body, and the URL query. See lib/sqlinjection.js.
 *  2. Schema - the body must match the input schema in conf/inputoutput.json. See
 *     lib/schemavalidator.js for what is supported. Every REST API needs a schema. To run one
 *     without it, add noSchema=true to its registry entry.
 */
const fs = require("fs");
const querystring = require("querystring");
const APPCONSTANTS = require(`${__dirname}/../constants.js`);
const sqlinjection = require(`${__dirname}/../sqlinjection.js`);
const schemavalidator = require(`${__dirname}/../schemavalidator.js`);

const INPUTOUTPUT_DISTM_KEY = "__org_monkshu_apiboss_inputoutput";
const ADD_SCHEMA = "Add a schema with updateconf, or noSchema=true to its registry entry.";

function initSync(apiregistry) {
    const confFile = `${APPCONSTANTS.CONF_DIR}/inputoutput.json`;
    const conf = CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY) || (fs.existsSync(confFile) ? JSON.parse(fs.readFileSync(confFile, "utf8")) : {});
    if (!CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY)) CLUSTER_MEMORY.set(INPUTOUTPUT_DISTM_KEY, conf);

    for (const [route, entry] of Object.entries(apiregistry)) {
        const query = querystring.parse(entry.split("?").slice(1).join("?"));
        if (query.url && _needsSchema(query) && !_hasSchema(conf[route])) LOG.warn(`API ${route} has no input schema, its calls will be rejected. ${ADD_SCHEMA}`);
    }
}

function checkSecurity(apiregentry, url, req, _headers, _servObject, reason) {
    if (reason._monkshu_early_check) return true;   // the body hasn't arrived yet
    if (!apiregentry.query.url) return true;    // not an API we proxy

    const reject = why => {reason.reason = `${why}, URL ${url}`; reason.code = 403; return false;}
    try {
        const {body, text} = _parseBody(req.data);
        const found = (text === undefined ? sqlinjection.findSQLInjection(body, "body") : sqlinjection.findSQLInjectionInText(text, "body")) ||
            _findSQLInjectionInQuery(url);
        if (found) return reject(`SQL injection blocked, in ${JSON.stringify(found.field.substring(0, 200))}, rule ${found.rule}`);

        if (apiregentry.query.notRESTAPI) return true;  // the schemas describe JSON only
        const route = APIREGISTRY.getAPIConf(url).route, inputoutput = CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY)?.[route];
        if (!_hasSchema(inputoutput)) return _needsSchema(apiregentry.query) ? reject(`No input schema for API ${route}. ${ADD_SCHEMA}`) : true;
        const isURLQuery = apiregentry.query.get?.toLowerCase() == "true";
        const schemaError = schemavalidator.findSchemaError(inputoutput.inputdata, body === undefined ? {} : body, isURLQuery);
        return schemaError ? reject(`Schema check failed, ${schemaError}`) : true;
    } catch (err) { return reject(`Payload check failed, ${err}`); }    // eg nested too deep, never let it through
}

const _hasSchema = inputoutput => schemavalidator.getBodySchema(inputoutput?.inputdata) !== undefined;
const _needsSchema = query => !query.notRESTAPI && query.noSchema?.toLowerCase() != "true";

function _findSQLInjectionInQuery(url) {
    for (const [key, value] of new URL(url).searchParams) {
        const found = sqlinjection.findSQLInjection({[key]: value}, "query"); if (found) return found; }
}

/** The body is only decoded for some content types, so decode it here if needed, else it would skip the checks */
function _parseBody(data) {
    if (!(Buffer.isBuffer(data) || typeof data == "string")) return {body: data};
    const text = data.toString("utf8");
    try {return {body: JSON.parse(text), text};} catch (err) {return {body: text, text};}
}

module.exports = {initSync, checkSecurity};
