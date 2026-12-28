/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 */
const test = require("node:test"), assert = require("node:assert");
const fs = require("fs"), os = require("os"), path = require("path");
const {APP, withSchema} = require("./payloadchecker.testutils.js");

// a stand-in for the parts of Monkshu which updateconf uses, with its conf in a temporary folder
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "apiboss-")), CONF_DIR = `${temp}/conf`; fs.mkdirSync(CONF_DIR);
test.after(() => fs.rmSync(temp, {recursive: true}));
fs.writeFileSync(`${temp}/crypt.js`, "exports.encrypt = text => text;"); fs.writeFileSync(`${temp}/apiregistry.js`, "");
global.CONSTANTS = {LIBDIR: temp, FALSE_RESULT: {result: false}, TRUE_RESULT: {result: true}};
global.APPCONSTANTS = {CONF_DIR, APP_NAME: "apiboss"};
let published = {}; APIREGISTRY.addAPI = async (path, entry) => published[path] = entry;

const updateconf = require(`${APP}/apis/updateconf.js`);

const API = {isrestapi: "YES", needsToken: "NO", needsBasicAuth: "NO", addsToken: "NO", apikey: "", customContentType: "",
    exposedmethod: "POST", backendurl: "http://backend/", backendurlmethod: "POST"};

/** Sends the given input schemas and APIs to updateconf */
async function update(inputdatas, apis = {}) {
    published = {}; fs.rmSync(`${CONF_DIR}/inputoutput.json`, {force: true});
    for (const name of ["ratelimits", "httpauths", "inputoutput"]) CLUSTER_MEMORY.set(`__org_monkshu_apiboss_${name}`, {});
    const inputoutput = {}; for (const [path, inputdata] of Object.entries(inputdatas)) inputoutput[path] = {inputdata, outputdata: {}};
    const apiregistrydata = {}; for (const [path, api] of Object.entries(apis)) apiregistrydata[path] = {...API, ...api};
    const {data} = await updateconf.doService({data: {data: [{rateLimit: {}}, {inputoutput}, {apiregistrydata}]}});
    const saved = fs.existsSync(`${CONF_DIR}/inputoutput.json`) ? JSON.parse(fs.readFileSync(`${CONF_DIR}/inputoutput.json`)) : {};
    return {...data, saved, published};
}

const GOOD = withSchema({type: "object", properties: {a: {type: "integer"}}});

test("valid schemas are saved", async () => {
    const {result, saved, published} = await update({"/a": GOOD}, {"/a": {}});
    assert.ok(result); assert.deepStrictEqual(saved["/a"].inputdata, GOOD); assert.match(published["/a"], /^\/apis\/restproxy\.js\?/);
});

test("one schema which isn't valid stops the whole update", async () => {
    for (const schema of [{type: "strin"}, {type: "object", requird: ["a"]}, {$ref: "#/components/schemas/Missing"}, null]) {
        const {result, reason, saved, published} = await update({"/a": GOOD, "/b": withSchema(schema)}, {"/a": {}, "/b": {}});
        assert.strictEqual(result, false); assert.match(reason, /input schema of \/b is not valid/);
        assert.deepStrictEqual([saved, published], [{}, {}]);
    }
});

test("a REST API needs a schema, unless it opts out", async () => {
    const {result, reason, published} = await update({}, {"/a": {}});
    assert.strictEqual(result, false); assert.match(reason, /\/a has no input schema/); assert.deepStrictEqual(published, {});

    const optedOut = await update({}, {"/a": {noSchema: "YES"}, "/soap": {isrestapi: "NO"}});
    assert.ok(optedOut.result); assert.match(optedOut.published["/a"], /noSchema=true&/); assert.doesNotMatch(optedOut.published["/soap"], /noSchema/);
});
