/*
 * (C) 2018 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Enforces rate policies. This one also indirectly ensures API has
 * the right key, as we enforce SLA policies based on keys.
 *
 * Each window is a ring of slots. Every slot remembers which time period
 * its count belongs to, so a slot from an older period is reset when it
 * is next used, and is left out of the sum. No timer is needed, and every
 * key is reset correctly, however many keys there are.
 *
 * Each worker keeps its own copy of the counts, and tells the others about
 * every call. Sharing the counts themselves loses calls, as workers then
 * overwrite each other's counts.
 */
const APPCONSTANTS = require(`${__dirname}/../constants.js`);

const RATELIMIT_DISTM_KEY = "__org_monkshu_apiboss_ratelimits";
const API_CALL_DISTM_KEY = "__org_monkshu_apiboss_call";
const WINDOWS = [   // limit name, label for errors, number of slots in the rolling window
    {limit: "callsPerSecond", label: "second", slots: 10},  // 100 ms slots
    {limit: "callsPerMinute", label: "minute", slots: 60},  // 1 second slots
    {limit: "callsPerHour", label: "hour", slots: 60},      // 1 minute slots
    {limit: "callsPerDay", label: "day", slots: 24},        // 1 hour slots
    {limit: "callsPerMonth", label: "month", slots: 31},    // 1 day slots
    {limit: "callsPerYear", label: "year", slots: 12}       // calendar month slots
];

const apiCallMap = {};  // ponytail: a worker which restarts after a crash starts from 0, persist the counts if that matters

function initSync(_apiregistry) {
    const conf = CLUSTER_MEMORY.get(RATELIMIT_DISTM_KEY) || require(`${APPCONSTANTS.CONF_DIR}/ratelimits.json`);
	LOG.info(`Read Policy, Rate Limits: ${JSON.stringify(conf)}`);
    if (!CLUSTER_MEMORY.get(RATELIMIT_DISTM_KEY)) CLUSTER_MEMORY.set(RATELIMIT_DISTM_KEY, conf);
    CLUSTER_MEMORY.listen(API_CALL_DISTM_KEY, (_, call) => {if (call.worker != process.pid) _countCall(call.key, call.periods);});
}

function checkSecurity(apiregentry, url, req, headers, servObject, reason) {
    if (reason._monkshu_early_check) return true;   // Monkshu checks again once the body arrives, don't count the call twice
    const apikeychecker = APIREGISTRY.getExtension("apikeychecker");
    if (!apikeychecker.checkSecurity(apiregentry, url, req, headers, servObject)) return false; // bad key

    const keysExpected = apiregentry.query.keys ? ((Array.isArray(apiregentry.query.keys) ? apiregentry.query.keys : [apiregentry.query.keys])) : [];

    // use the key which was accepted, else a junk x-api-key plus a valid org_monkshu_apikey skips the limits
    const allowedKeys = keysExpected.flatMap(keys => keys.split(","));
    const key = !keysExpected.length ? apiregentry.query.ratelimitkey :    // APIs without keys can name the limit to use
        [headers["x-api-key"], headers["org_monkshu_apikey"]].find(keyThis => allowedKeys.includes(keyThis));

    if (!key) return true;  // no key, so no ratelimit

    const rateLimits = CLUSTER_MEMORY.get(RATELIMIT_DISTM_KEY)[key];
    if (!rateLimits) return true; // no SLA for this API Key

    const periods = _getCurrentPeriods();
    const windows = _countCall(key, periods);
    CLUSTER_MEMORY.set(API_CALL_DISTM_KEY, {worker: process.pid, key, periods});   // tell the other workers

    for (let i = 0; i < WINDOWS.length; i++) {
        const limit = rateLimits[WINDOWS[i].limit];
        if (limit && _sumWindow(windows[i], periods[i], WINDOWS[i].slots) > limit) {
            reason.reason = `Rate limit: Calls per ${WINDOWS[i].label} exceeded for key: ${key}`; reason.code = 429; return false;
        }
    }

    return true;
}

/** Counts the call in every window, and returns the windows for the key */
function _countCall(key, periods) {
    if (!apiCallMap[key]) apiCallMap[key] = _createCallMap();
    const windows = apiCallMap[key].windows;
    for (let i = 0; i < WINDOWS.length; i++) {
        const window = windows[i], slot = periods[i] % WINDOWS[i].slots;
        if (window.periods[slot] < periods[i]) {window.periods[slot] = periods[i]; window.counts[slot] = 0;}  // slot is from an older period
        if (window.periods[slot] == periods[i]) window.counts[slot]++;
    }
    return windows;
}

/** Returns the current period number for each window, in the order of WINDOWS */
function _getCurrentPeriods() {
    const now = Date.now(), date = new Date(now);
    return [Math.floor(now/100), Math.floor(now/1000), Math.floor(now/60000), Math.floor(now/3600000),
        Math.floor(now/86400000), date.getFullYear()*12 + date.getMonth()];
}

function _createCallMap() {
    const windows = [];
    for (const windowDef of WINDOWS) {
        const counts = [], periods = [];
        for (let i = 0; i < windowDef.slots; i++) {counts[i] = 0; periods[i] = -1;}
        windows.push({counts, periods});
    }
    return {windows};
}

function _sumWindow(window, currentPeriod, slots) {
    let sum = 0;
    for (let i = 0; i < slots; i++) if (window.periods[i] > currentPeriod - slots) sum += window.counts[i];
    return sum;
}

module.exports = {initSync, checkSecurity};
