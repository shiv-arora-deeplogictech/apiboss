/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Finds SQL injection in data, using libinjection - see 3p/libinjection.
 *
 * This is a second line of defense. No filter finds every attack, so the backends must use
 * parameterized queries, and database accounts with only the rights they need.
 */
const fs = require("fs");

const LIBINJECTION = new WebAssembly.Module(fs.readFileSync(`${__dirname}/../3p/libinjection/libinjection.wasm`));
const WASM_PAGE = 65536, FINGERPRINT_SIZE = 8;

// attacks which libinjection doesn't report, as they have no quotes. Keep these narrow, so they don't match normal text.
const EXTRA_RULES = {
    "always true": /^\s*(-?\d+)[\s)]*(?:\bor\b|\|\|)[\s(]*(?:true\b|not\s+false\b|\1[\s)]*(?:$|;|#|--)|[\w.]+\s*(?:[<>]|!=))/i,   // 1 or true, 1 or 1, 1 or id>0
    "stacked shutdown": /;\s*shutdown\s*(?:with\s+nowait\s*)?(?:$|;|#|--)/i,
    "stacked exec": /;\s*exec(?:ute)?\s+(?:\w+\.\.?)*(?:sp|xp)_\w/i,
    "stacked grant": /;\s*(?:grant|revoke)\s+(?:all|alter|create|delete|drop|execute|insert|select|update)\b[\w\s,.*]{1,200}?\s(?:on|to|from)\s/i,
    "procedure analyse": /\bprocedure\s+analyse\s*\(/i
};

const JSON_STRINGS = /"(?:[^"\\]|\\.)*"/g;

let libinjection;

/**
 * Finds SQL injection in all the keys and values of the given data.
 * @param data The data, eg a decoded JSON body
 * @param field The name of the data, eg body
 * @param exceptFields Optional: The fields to skip, including everything inside them, eg ["body.items[].note"]
 * @return The first one found, as {field, rule}, eg {field: "body.items[].name", rule: "s&1c"}. Undefined if none. The rule
 *         is libinjection's fingerprint, or the name of the extra rule.
 */
const findSQLInjection = (data, field, exceptFields) => _findFirst(_getTexts(data, field), exceptFields);

/** Same as findSQLInjection, for a body which is not decoded. It can be JSON, XML, a form, multipart or plain text. */
function findSQLInjectionInText(text, field, exceptFields) {
    let json; try {json = JSON.parse(text);} catch (err) {return _findFirst(_splitText(text, field), exceptFields);}
    return findSQLInjection(json, field, exceptFields) || _findFirst(_getRepeatedJSON(text, json, field), exceptFields);
}

function _findFirst(texts, exceptFields = []) {
    for (const [field, text] of texts) {
        if (exceptFields.some(except => field == except || field.startsWith(`${except}.`) || field.startsWith(`${except}[]`))) continue;
        const rule = _findRule(text); if (rule) return {field, rule};
    }
}

function* _getTexts(data, field) {
    if (typeof data == "string") yield [field, data];
    else if (Array.isArray(data)) for (const item of data) yield* _getTexts(item, `${field}[]`);
    else if (data && typeof data == "object") for (const [key, value] of Object.entries(data)) {
        yield [field, key]; yield* _getTexts(value, `${field}.${key}`); }
}

/** The content type can't be trusted, so this doesn't use it, and returns the parts of the text for every type it may be */
function* _splitText(text, field) {
    const isForm = /^[^\s=]+=\S*$/.test(text);   // spaces are encoded in a form
    if (/<[^<>]*>/.test(text)) {    // XML - what is before the first tag, then the attributes of each tag, and the text after it
        yield [field, text.substring(0, text.indexOf("<"))];
        for (const [, tag, content] of text.matchAll(/<([^<>]*)>([^<]*)/g)) {
            const name = tag.match(/^\/?(?:[\w-]+:)?([\w.-]+)/)?.[1], fieldThis = name ? `${field}.${name}` : field;
            yield [fieldThis, content];
            for (const [, , value] of tag.matchAll(/=\s*(["'])(.*?)\1/gs)) yield [fieldThis, value];
        }
        for (const [, content] of text.matchAll(/<!\[CDATA\[(.*?)\]\]>/gs)) yield [field, content];
    } else if (!isForm) {yield [field, text]; for (const line of text.split(/[\r\n]+/)) yield [field, line];}    // plain text or multipart

    if (text.includes("=")) for (const [key, value] of new URLSearchParams(text)) yield* _getTexts({[key]: value}, field);
}

/** JSON.parse keeps only the last of the repeated keys, but the backend may use another one. So this returns all the strings. */
function* _getRepeatedJSON(text, json, field) {
    const strings = text.match(JSON_STRINGS) || [], stringsParsed = JSON.stringify(json).match(JSON_STRINGS) || [];
    if (strings.length != stringsParsed.length) for (const string of strings) yield [field, JSON.parse(string)];
}

function _findRule(text) {
    const decoded = _decode(text);
    for (const variant of new Set([text, decoded, decoded.normalize("NFKC")])) {  // NFKC converts full width characters
        const fingerprint = _runLibinjection(variant); if (fingerprint) return fingerprint;
        for (const [name, pattern] of Object.entries(EXTRA_RULES)) if (pattern.test(variant)) return name;
    }
}

/** @return The fingerprint if the text is SQL injection. Undefined if not. */
function _runLibinjection(text) {
    if (!libinjection) libinjection = new WebAssembly.Instance(LIBINJECTION).exports;
    const {memory, sqli, __heap_base} = libinjection, bytes = Buffer.from(text);
    const fingerprintStart = __heap_base.value, textStart = fingerprintStart + FINGERPRINT_SIZE;

    const missing = textStart + bytes.length - memory.buffer.byteLength;
    if (missing > 0) memory.grow(Math.ceil(missing / WASM_PAGE));
    new Uint8Array(memory.buffer).set(bytes, textStart);

    let result; try {result = sqli(textStart, bytes.length, fingerprintStart);}
    catch (err) {libinjection = undefined; throw err;}  // its state is unknown after a crash, so start a new one
    if (result == -1) throw new Error("libinjection could not parse the text");
    if (result == 1) return Buffer.from(memory.buffer, fingerprintStart, FINGERPRINT_SIZE).toString("latin1").split("\0")[0];
}

/** Undoes URL (upto twice) and HTML / XML encoding */
function _decode(text) {
    const decodeURL = encoded => encoded.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    return decodeURL(decodeURL(text.replace(/\+/g, " "))).replace(/&#x0*([0-9a-f]{1,2});/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
        .replace(/&#0*(\d{1,3});/g, (_, code) => String.fromCharCode(code)).replace(/&apos;/gi, "'").replace(/&quot;/gi, '"')
        .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&amp;/gi, "&");
}

module.exports = {findSQLInjection, findSQLInjectionInText};
