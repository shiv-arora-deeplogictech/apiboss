/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 */
const test = require("node:test"), assert = require("node:assert");
const {check, checker, withSchema} = require("./payloadchecker.testutils.js");

const accepts = (inputdata, body, options) => {
    const result = check(body, {inputdata, ...options}); assert.ok(result.allowed, `${JSON.stringify(body)} was rejected: ${result.reason}`); }
const rejects = (inputdata, body, why, options) => {
    const result = check(body, {inputdata, ...options}); assert.ok(!result.allowed, `${JSON.stringify(body)} was accepted`);
    assert.strictEqual(result.code, 403); assert.match(result.reason, why); }

test("value keywords", () => {
    for (const [schema, good, bad] of [
        [{type: "string", maxLength: 3}, "abc", "abcd"],
        [{type: "string", enum: ["a", "b"]}, "a", "z"],
        [{type: "string", pattern: "^\\d+$"}, "12", "ab"],
        [{type: "integer", minimum: 1}, 1, 0],
        [{type: "string", format: "email"}, "a@example.com", "nope"],
        [{type: "string", format: "date-time"}, "2026-12-28T10:00:00Z", "today"],
        [{type: "array", maxItems: 1, items: {type: "integer"}}, [1], [1, 2]],
        [{type: "array", items: {type: "integer"}}, [1], ["a"]],
        [{type: "string", nullable: true}, null, 1],
        [{type: ["string", "null"]}, null, 1],
        [{type: "string"}, "a", null]
    ]) {
        const inputdata = withSchema({type: "object", properties: {field: schema}});
        accepts(inputdata, {field: good}); rejects(inputdata, {field: bad}, /Schema check failed, body\/field[ /]/);
    }
});

test("required fields, and an empty body", () => {
    const inputdata = withSchema({type: "object", required: ["id"], properties: {id: {type: "integer"}}});
    accepts(inputdata, {id: 1}); rejects(inputdata, {}, /'id'/); rejects(inputdata, undefined, /'id'/);
});

test("$ref, also recursive", () => {
    const inputdata = withSchema({$ref: "#/components/schemas/User"}, {User: {type: "object", required: ["name"],
        properties: {name: {type: "string"}, manager: {$ref: "#/components/schemas/User"}}}});
    accepts(inputdata, {name: "a", manager: {name: "b"}});
    rejects(inputdata, {name: "a", manager: {}}, /body\/manager /);
    rejects(inputdata, {name: "a", evil: 1}, /found evil/);
    rejects(inputdata, {name: "a", manager: {name: "b", evil: 1}}, /body\/manager .*found evil/);
});

test("allOf and oneOf", () => {
    const allOf = withSchema({allOf: [{$ref: "#/components/schemas/Base"}, {type: "object", required: ["b"], properties: {b: {type: "integer"}}}]},
        {Base: {type: "object", required: ["a"], properties: {a: {type: "integer"}}}});
    accepts(allOf, {a: 1, b: 2}); rejects(allOf, {a: 1}, /'b'/); rejects(allOf, {b: 1}, /'a'/); rejects(allOf, {a: 1, b: 2, c: 3}, /found c/);

    const oneOf = withSchema({oneOf: [{type: "object", required: ["card"], properties: {card: {type: "string"}}},
        {type: "object", required: ["iban"], properties: {iban: {type: "string"}}}]});
    accepts(oneOf, {card: "1"}); accepts(oneOf, {iban: "1"}); rejects(oneOf, {}, /required/); rejects(oneOf, {card: "1", iban: "1"}, /./);
});

test("nullable next to a $ref, as OpenAPI tools write it", () => {
    const inputdata = withSchema({type: "object", properties: {address: {nullable: true, allOf: [{$ref: "#/components/schemas/Address"}]}}},
        {Address: {type: "object", properties: {city: {type: "string"}}}});
    accepts(inputdata, {address: null}); accepts(inputdata, {address: {city: "Pune"}});
    rejects(inputdata, {address: {city: 1}}, /body\/address/); rejects(inputdata, {address: {evil: 1}}, /body\/address/);
});

test("unknown fields", () => {
    const properties = {a: {type: "integer"}};
    rejects(withSchema({type: "object", properties}), {a: 1, b: 2}, /found b/);
    rejects(withSchema({type: "object", additionalProperties: false}), {b: 2}, /found b/);
    accepts(withSchema({type: "object", properties, additionalProperties: true}), {a: 1, b: 2});
    accepts(withSchema({type: "object"}), {b: 2}); accepts(withSchema({}), {b: 2});
    const typed = withSchema({type: "object", additionalProperties: {type: "integer"}});
    accepts(typed, {b: 2}); rejects(typed, {b: "2"}, /body\/b must be integer/);
    rejects(withSchema({type: "object", properties}), JSON.parse('{"__proto__": 1}'), /__proto__/);
});

test("types in a URL query", () => {
    const options = {entry: "get=true"}, inputdata = withSchema({type: "object", properties: {name: {type: "string", maxLength: 3},
        age: {type: "integer"}, active: {type: "boolean"}}});
    const body = {name: 123, age: 5, active: true};
    accepts(inputdata, body, options); assert.deepStrictEqual(body, {name: 123, age: 5, active: true}, "the body was changed");
    rejects(inputdata, {name: 1234}, /body\/name must NOT have more than 3/, options);
    rejects(inputdata, {age: true}, /body\/age/, options); rejects(inputdata, {age: "5"}, /body\/age/, options);
    rejects(inputdata, {name: null}, /body\/name/, options);
    rejects(inputdata, {name: 123}, /body\/name must be string/); rejects(inputdata, {name: 123}, /body\/name/, {entry: "get=false"});
});

test("OpenAPI annotations and extensions are allowed", () => accepts(withSchema({type: "object", "x-owner": "me", example: {a: 1},
    properties: {a: {type: "integer", format: "int32", description: "An ID", example: 1, readOnly: true, "x-order": 1}}}), {a: 1}));

test("a schema which isn't valid lets nothing through", () => {
    for (const schema of [{type: "strin"}, {typ: "string"}, {type: "string", pattern: "("}, {$ref: "#/components/schemas/Missing"},
        {type: "string", format: "emial"}, {type: "integer", minimum: "1"}, false, null, [], "string"]) rejects(withSchema(schema), "a", /Payload check failed/);
    rejects(withSchema({$ref: "#/components/schemas/A"}, {A: {type: "object", required: "a"}}), {a: 1}, /Payload check failed/);
});

test("a body which wasn't decoded is still checked", () => {
    const inputdata = withSchema({type: "object", properties: {a: {type: "integer"}}});
    accepts(inputdata, Buffer.from('{"a": 1}')); rejects(inputdata, Buffer.from('{"a": "x"}'), /body\/a/); rejects(inputdata, Buffer.from("a=1"), /body must be object/);
});

test("APIs which aren't REST and the early check are skipped", () => {
    const inputdata = withSchema({type: "object", required: ["a"]});
    accepts(inputdata, Buffer.from("<a/>"), {entry: "notRESTAPI=true"}); accepts(inputdata, {}, {early: true});
});

test("a REST API needs a schema, unless it opts out", () => {
    for (const inputdata of [undefined, {}, {requestBody: {}}]) {
        rejects(inputdata, {a: 1}, /No input schema for API \/test/); rejects(inputdata, {a: 1}, /No input schema/, {entry: "noSchema=false"});
        accepts(inputdata, {a: 1}, {entry: "noSchema=true"}); accepts(inputdata, "a", {entry: "notRESTAPI=true"});
    }
    rejects(withSchema({type: "object", required: ["a"]}), {}, /'a'/, {entry: "noSchema=true"});    // a schema which is there is used
});

test("APIs without a schema are logged at startup", () => {
    const before = LOG.warn, warnings = []; LOG.warn = message => warnings.push(message);
    checker.initSync({"/none": "/apis/restproxy.js?keys=a&url=b", "/optout": "/apis/restproxy.js?noSchema=true&url=b",
        "/soap": "/apis/httpproxy.js?notRESTAPI=true&url=b", "/local": "/apis/echo.js?keys=a", "/noquery": "/apis/echo.js"});
    LOG.warn = before; assert.strictEqual(warnings.length, 1); assert.match(warnings[0], /API \/none has no input schema/);
});
