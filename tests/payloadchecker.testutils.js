/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Runs the payload checker without a Monkshu server.
 */
const fs = require("fs");
const querystring = require("querystring");

const APP = `${__dirname}/../backend/apps/apiboss`, INPUTOUTPUT_KEY = "__org_monkshu_apiboss_inputoutput";

const memory = {}, logs = [];
global.LOG = {}; for (const level of ["debug", "info", "warn", "error"]) LOG[level] = message => logs.push(`${level}: ${message}`);
global.CLUSTER_MEMORY = {get: key => memory[key], set: (key, value) => memory[key] = value};
global.APIREGISTRY = {getAPIConf: url => ({route: new URL(url).pathname})};

const checker = require(`${APP}/lib/apiregistry_extensions/apibosspayloadchecker.js`);

/** Starts the checker with the given conf/payloadchecker.json, which can also be text. By default SQL injection is blocked. */
function init(conf = {sqlInjection: {mode: "block"}}, apiregistry = {}) {
    logs.length = 0; const readFileSync = fs.readFileSync;
    fs.readFileSync = (file, ...args) => file.endsWith("payloadchecker.json") ? (typeof conf == "string" ? conf : JSON.stringify(conf)) : readFileSync(file, ...args);
    try {checker.initSync(apiregistry);} finally {fs.readFileSync = readFileSync;}
    return [...logs];
}
init();

/** Sends the data to the API at /test. The options are the registry entry's query, inputdata and the URL's search. */
function check(data, {entry = "", inputdata, search = "", early} = {}) {
    logs.length = 0; memory[INPUTOUTPUT_KEY] = {"/test": {inputdata}};
    const reason = early ? {_monkshu_early_check: true} : {};
    const allowed = checker.checkSecurity({query: querystring.parse(`url=http%3A%2F%2Fbackend%2F&${entry}`)},
        `http://localhost/test${search}`, {data}, {}, {}, reason);
    return {allowed, ...reason, logs: [...logs]};
}

const withSchema = (schema, schemas) => ({requestBody: {content: {"application/json": {schema}}}, ...(schemas ? {components: {schemas}} : {})});

module.exports = {APP, check, init, withSchema};
