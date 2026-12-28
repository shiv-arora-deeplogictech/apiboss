/**
 * (C) 2020 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 * 
 * Injects custom headers from APIBoss
 */

// These describe the backend's connection to us, not ours to the client. Forwarding them hangs gzip clients, and crashes HTTP/2
const CONNECTION_HEADERS = ["connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding"];

function injectResponseHeaders(apiregentry, url, response, requestHeaders, responseHeaders) {
    const headersToAdd = response?.headers;
    if (headersToAdd) for (const headerName of Object.keys(headersToAdd)) 
        if (!CONNECTION_HEADERS.includes(headerName.toLowerCase())) responseHeaders[headerName] = headersToAdd[headerName];
    if (response.data.result) APIREGISTRY.getExtension("jwttokenmanager").injectResponseHeaders(apiregentry, url, response, requestHeaders, responseHeaders);
}

module.exports = {injectResponseHeaders};
