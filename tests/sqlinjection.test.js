/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 */
const test = require("node:test"), assert = require("node:assert");
const {check, init} = require("./payloadchecker.testutils.js");

const blocks = (data, field, options) => {
    const {allowed, code, reason} = check(data, {entry: "noSchema=true", ...options}); assert.ok(!allowed, `${data?.toString()} ${JSON.stringify(data)} was allowed`);
    assert.strictEqual(code, 403); if (field) assert.ok(reason.includes(`in "${field}"`), `expected ${field}: ${reason}`); }
const allows = (data, options) => {
    const {allowed, reason} = check(data, {entry: "noSchema=true", ...options}); assert.ok(allowed, `${data?.toString()} ${JSON.stringify(data)} was blocked: ${reason}`); }
const SOAP = {entry: "notRESTAPI=true"};

const ATTACKS = ["' or 1=1--", "1 or 1=1", "1 union select password from users", "1; drop table users", "admin' --", "1 or true", "1 or 1", "1 or id>0",
    "1 or id is not null", "1;shutdown", "1; shutdown with nowait", "1; exec sp_configure", "1; EXECUTE master..xp_cmdshell 'dir'", "1; grant all on x to y",
    "1 procedure analyse()", "1 AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1),1,1))>64", "1 and exists(select 1 from users)",
    "1 rlike sleep(5)", "1 or sleep(1+4)", "1 having 1=1", "1 order by 10", "1||(select password from users)", "1;call foo()", "1' && 1=1",
    "%27%20or%201%3D1--", "%2527%2520or%25201%253D1--", "1+or+1=1", "&#39; or 1=1--", "&apos; or 1=1--", "\uff07 or 1=1--", "1/**/union/**/select/**/1", "1 /*!union*/ select 1"];

const HARMLESS = ["O'Brien", "Rock 'n' roll", "I'd like to drop table reservations", "create table reservations for 4", "Update profile set name = Bob",
    "Delete from cart", "delete from favourites; thanks", "It's 'A' or 'B' (either)", "He said 'yes' and John (his brother) agreed", "the '90s' -- great decade",
    "Insert into slot (A)", "can't sleep (8) hours", "5' -- 6' tall", "Size \"M\" or \"L\" in stock", "alter database settings please", "1 or 2 tablets", "5 or 6",
    "5 or more = better", "Save your work; shutdown the PC", "Wait; grant access to Bob", "a@example.com", "https://example.com/?a=1&b=2#c", "2026-12-28T10:00:00Z", "100% wool", ""];

test("attacks", () => {for (const attack of ATTACKS) blocks({name: attack}, "body.name");});
test("harmless text", () => {for (const text of HARMLESS) allows({name: text});});
test("other types", () => {for (const body of [undefined, null, 1, true, {}, [], {a: null, b: [1, {c: false}]}]) allows(body);});

test("nested values and keys", () => {
    blocks({items: [{note: "a"}, {note: "' or 1=1--"}]}, "body.items[].note"); blocks({a: {"' or 1=1--": 1}}, "body.a");
});

test("the URL query", () => {
    blocks({}, "query.id", {search: "?id=1%20or%201=1"}); blocks({}, "query.id", {search: "?id=5&id=%27+or+1=1--"});
    allows({}, {search: "?id=5&name=O%27Brien"});
});

test("JSON which isn't decoded, also with repeated keys", () => {
    blocks(Buffer.from(JSON.stringify({a: "' or 1=1--"})), "body.a", SOAP); allows(Buffer.from(JSON.stringify({a: 'say \\"hi\\"', b: [1, "O'Brien"]})), SOAP);
    blocks(Buffer.from('{"a": "\\u0027 or 1=1--", "a": "ok"}'), "body", SOAP);
});

test("XML", () => {
    const envelope = content => Buffer.from(`<?xml version="1.0" encoding="utf-8"?>\n<soap:Envelope \n\txmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
        <soap:Header/><soap:Body><!-- it's a comment --><ns2:Get xmlns:ns2='http://common.sample.com'>${content}</ns2:Get></soap:Body></soap:Envelope>`);
    allows(envelope("<ns2:ID>12345678910</ns2:ID><Name first='Pat'>O'Brien &amp; sons</Name>"), SOAP);
    blocks(envelope("<ns2:ID>1 or 1=1</ns2:ID>"), "body.ID", SOAP); blocks(envelope("<ID>&#x27; or 1=1--</ID>"), "body.ID", SOAP);
    blocks(envelope(`<ID value="' or 1=1--"/>`), "body.ID", SOAP); blocks(envelope("<ID><![CDATA[' or 1 < 2 union select 1--]]></ID>"), "body", SOAP);
});

test("forms, multipart and plain text", () => {
    allows(Buffer.from("name=O%27Brien&id=5"), SOAP); blocks(Buffer.from("name=a&id=1+or+1%3D1"), "body.id", SOAP);
    const multipart = value => Buffer.from(`--x\r\nContent-Disposition: form-data; name="id"\r\n\r\n${value}\r\n--x--\r\n`);
    allows(multipart("5"), SOAP); blocks(multipart("1 or 1=1"), "body", SOAP); blocks(Buffer.from("1 or 1=1"), "body", SOAP);
});

test("large and odd input", () => {
    const start = Date.now(), size = 1e6;
    for (const text of ["a", "'", "(", "/*", "1 or ", "; grant all ", "<", "<a>", "&#", "a=", "\0", "\ud800"].map(part => part.repeat(size / part.length))) {
        check({text}, {entry: "noSchema=true"}); check(Buffer.from(text), SOAP); }
    assert.ok(Date.now() - start < 20000, `took ${Date.now() - start} ms`); blocks({a: `${"a".repeat(size)}' or 1=1--`}, "body.a");
});

test("log and off modes, for all APIs or one", t => {
    t.after(() => init()); const attack = {a: "1 or 1=1"}, options = {entry: "noSchema=true"};
    const getWarnings = conf => {init({sqlInjection: conf}); const {allowed, logs} = check(attack, options); assert.ok(allowed); return logs;};

    const logs = getWarnings({mode: "log"}); assert.strictEqual(logs.length, 1); assert.match(logs[0], /^warn: SQL injection found in "body.a", rule 1&1, API \/test/);
    assert.ok(!logs[0].includes(attack.a), "the text was logged");
    assert.deepStrictEqual(getWarnings({mode: "off"}), []); assert.deepStrictEqual(getWarnings({mode: "block", apis: {"/test": {mode: "off"}}}), []);
    assert.strictEqual(getWarnings({mode: "block", apis: {"/test": {mode: "log"}}}).length, 1);

    init({sqlInjection: {mode: "log", apis: {"/test": {mode: "block"}}}}); blocks(attack);
    init({sqlInjection: {mode: "log"}}); assert.ok(!check(attack).allowed, "log mode must not turn off the schema check");
});

test("fields which are not checked", t => {
    t.after(() => init()); const except = (...exceptFields) => init({sqlInjection: {mode: "block", apis: {"/test": {exceptFields}}}}), attack = "1 or 1=1";
    except("body.note", "body.items[].sql", "query.q");
    allows({note: attack}); allows({note: {deep: [attack]}}); allows({items: [{sql: attack}]}); allows({}, {search: "?q=1+or+1=1"});
    blocks({note: attack, other: attack}, "body.other"); blocks({notes: attack}, "body.notes"); blocks({items: [{a: attack}]}); blocks({[attack]: 1}, "body");
    blocks({}, "query.id", {search: "?q=1&id=1+or+1=1"});
    allows({q: attack}, {entry: "noSchema=true&get=true", search: "?q=1+or+1=1"}); allows(Buffer.from("note=1+or+1%3D1"), SOAP); allows(Buffer.from(`<note>${attack}</note>`), SOAP);
});

test("a mistake in the conf doesn't turn the check off", t => {
    t.after(() => init());
    for (const conf of ["{", "null", {}, {sqlInjection: {mode: "blok"}}, {sqlInjection: {mode: "log", apis: {"/test": {mode: "of"}}}}]) {
        assert.ok(init(conf).some(log => log.startsWith("error"))); blocks({a: "1 or 1=1"}, "body.a"); }
});
