/**
 * (C) 2020 TekMonks. All rights reserved.
 *
 * List User APIs
 */
 const cryptmod = require(`${CONSTANTS.LIBDIR}/crypt.js`);
 const fs = require("fs");
 const publish = require(`${__dirname}/publish.js`);
 const RATELIMIT_DISTM_KEY = "__org_monkshu_apiboss_ratelimits";
 const HTTPAUTH_DISTM_KEY = "__org_monkshu_apiboss_httpauths";
 const INPUTOUTPUT_DISTM_KEY = "__org_monkshu_apiboss_inputoutput";
 const API_REG_DISTM_KEY = "__org_monkshu_apiregistry_key";
 const apiregistry = require(`${CONSTANTS.LIBDIR}/apiregistry.js`);
 const schemavalidator = require(`${__dirname}/../lib/schemavalidator.js`);


let updateChain = Promise.resolve();    // serializes updates, else concurrent requests interleave the read-modify-write of the conf files

exports.doService = async jsonReq => {
    if (!validateRequest(jsonReq)) { LOG.error(`Bad API list request ${jsonReq ? JSON.stringify(jsonReq) : "null"}.`); return { data: CONSTANTS.FALSE_RESULT }; }
    else{
        const reason = _findSchemaProblem(jsonReq.data.data);  // check first, so a bad request changes nothing
        if (reason) { LOG.error(`Configuration not updated, ${reason}`); return { data: { ...CONSTANTS.FALSE_RESULT, reason } }; }

        const result = updateChain = updateChain.catch(_=>{}).then(async _ => {
            await _generateRateLimit(jsonReq);
            await _generateHttpBasicAuth(jsonReq);
            await _generateInputOutput(jsonReq);
            await _generateApiRegistry(jsonReq);
            return {data: {result: true}}
        });
        return result;
    }
}

/** @return Why the input schemas in the request can't be saved. Undefined if there is no problem. */
function _findSchemaProblem(req) {
    for (const [path, {inputdata}] of Object.entries(req[1]?.inputoutput || {})) {
        if (schemavalidator.getBodySchema(inputdata) === undefined) continue;
        const error = schemavalidator.findErrorInSchema(inputdata);
        if (error) return `the input schema of ${path} is not valid: ${error}`;
    }
    for (const [path, api] of Object.entries(req[2]?.apiregistrydata || {})) {
        if (api.isrestapi !== "YES" || api.noSchema == "YES") continue;
        const {inputdata} = req[1]?.inputoutput?.[path] || CLUSTER_MEMORY.get(INPUTOUTPUT_DISTM_KEY)?.[path] || {};
        if (schemavalidator.getBodySchema(inputdata) === undefined) return `${path} has no input schema. Add one, or set noSchema to YES to run it without one`;
    }
}

async function updateCluster(apiregkey,key,value,regFile) {
    const apireg = CLUSTER_MEMORY.get(apiregkey);
    apireg[key] = value;
    CLUSTER_MEMORY.set(apiregkey, apireg);
    const regFileObj = JSON.parse(await fs.promises.readFile(regFile));
    regFileObj[key] = value;
    await fs.promises.writeFile(regFile, JSON.stringify(regFileObj, null, 4));
}

async function _generateRateLimit(jsonReq) {
    await _ensureFileExists(`${APPCONSTANTS.CONF_DIR}/ratelimits.json`);
    await _writeFile(jsonReq.data.data);
}

async function _generateHttpBasicAuth(jsonReq) {
    await _ensureFileExists(`${APPCONSTANTS.CONF_DIR}/httpbasicauths.json`);
    await _writeHttpBasiAuth(jsonReq.data.data);
}

async function _generateInputOutput(jsonReq) {
    await _ensureFileExists(`${APPCONSTANTS.CONF_DIR}/inputoutput.json`);
    await _writeInputOutput(jsonReq.data.data);
}

async function _generateApiRegistry (jsonReq) {
    await _ensureFileExists(`${APPCONSTANTS.CONF_DIR}/apiregistry.json`);
    await _writeApiRegistry(jsonReq.data.data);
}

async function _ensureFileExists(path) {
    if(!fs.existsSync(path)) await fs.promises.writeFile(path, JSON.stringify({}));
}

async function _writeFile(req) {
    let file = await fs.promises.readFile(`${APPCONSTANTS.CONF_DIR}/ratelimits.json`);
    let data = JSON.parse(file);
            for(let key in req[0].rateLimit){
                data[key] = {
                    "callsPerSecond": parseInt(req[0].rateLimit[key].persec) ? parseInt(req[0].rateLimit[key].persec) : '', 
                    "callsPerMinute": parseInt(req[0].rateLimit[key].permin) ? parseInt(req[0].rateLimit[key].permin) : '',
                    "callsPerHour": parseInt(req[0].rateLimit[key].perhour) ? parseInt(req[0].rateLimit[key].perhour) : '', 
                    "callsPerDay": parseInt(req[0].rateLimit[key].perday) ? parseInt(req[0].rateLimit[key].perday) : '', 
                    "callsPerMonth": parseInt(req[0].rateLimit[key].permonth) ? parseInt(req[0].rateLimit[key].permonth) : '', 
                    "callsPerYear": parseInt(req[0].rateLimit[key].peryear) ? parseInt(req[0].rateLimit[key].peryear) : ''
                };
                await updateCluster(RATELIMIT_DISTM_KEY, key, data[key], `${APPCONSTANTS.CONF_DIR}/ratelimits.json`);
            }
}

async function _writeHttpBasiAuth(req) {
    let file = await fs.promises.readFile(`${APPCONSTANTS.CONF_DIR}/httpbasicauths.json`);
    let data = JSON.parse(file);
            for(let key in req[0].rateLimit){
                if(req[0].rateLimit[key].userid && req[0].rateLimit[key].password){
                    let base64Str = Buffer.from(`${req[0].rateLimit[key].userid}:${req[0].rateLimit[key].password}`).toString("base64");
                    data[key] = `${cryptmod.encrypt(base64Str)}`;
                    await updateCluster(HTTPAUTH_DISTM_KEY, key, data[key], `${APPCONSTANTS.CONF_DIR}/httpbasicauths.json`);
                }
            }
}

async function _writeInputOutput(req){
    for(let key in req[1].inputoutput) {
        const value = {
            "inputdata" : req[1].inputoutput[key].inputdata,
            "outputdata" : req[1].inputoutput[key].outputdata
        }
        await updateCluster(INPUTOUTPUT_DISTM_KEY, key, value, `${APPCONSTANTS.CONF_DIR}/inputoutput.json`);
    }
}

async function _writeApiRegistry (req) {
    let file = await fs.promises.readFile(`${APPCONSTANTS.CONF_DIR}/apiregistry.json`);
    let data = JSON.parse(file);
    for(let key in req[2].apiregistrydata) {
        let value = '?';
        if(req[2].apiregistrydata[key].isrestapi !== "YES") value+= `&notRESTAPI=true`
        if(req[2].apiregistrydata[key].noSchema == "YES") value+= `&noSchema=true`
        if(req[2].apiregistrydata[key].needsToken == "YES") value+= `&needsToken=${req[2].apiregistrydata[key].jwtsubject}`
        if(req[2].apiregistrydata[key].needsBasicAuth !== "NO") value+= `&needsBasicAuth=true`
        if(req[2].apiregistrydata[key].addsToken !== "NO") value+= `&addsToken=sub:${req[2].apiregistrydata[key].tokensubject}`
        if(req[2].apiregistrydata[key].apikey.length) value+= `&keys=${req[2].apiregistrydata[key].apikey}`
        if(req[2].apiregistrydata[key].customContentType.length) value+= `&customContentType=${req[2].apiregistrydata[key].customContentType}`
        if(req[2].apiregistrydata[key].exposedmethod.toLowerCase() == "get") value+= `&get=true`

        value+= `&url=${encodeURIComponent(`${req[2].apiregistrydata[key].backendurl}`)}`
        value+= `&method=${req[2].apiregistrydata[key].backendurlmethod}`
        if(req[2].apiregistrydata[key].injected || req[2].apiregistrydata[key].passthrough) {
            value+= `&headers=`;
            let headerObj={};
            for(const item in req[2].apiregistrydata[key].injected) {
                headerObj[item] = req[2].apiregistrydata[key].injected[item];
            }
            if(req[2].apiregistrydata[key].passthrough){
                headerObj["x-apiboss-passthru-headers"] = req[2].apiregistrydata[key].passthrough.split(",");
            }
            value+= `${encodeURIComponent(JSON.stringify(headerObj))}`;
        }
        if(req[2].apiregistrydata[key].isrestapi !== "YES") { await publish.doService({data: {path: `${key}`, apiregentry: `/apis/httpproxy.js?${value.slice(2)}`}}) 
        }
        else { 
            await publish.doService({data: {path: `${key}`, apiregentry: `/apis/restproxy.js?${value.slice(2)}`}}) 
        }
    }
}

const validateRequest = jsonReq => jsonReq ? true : false;