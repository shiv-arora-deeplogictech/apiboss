<p align="center">
  <img src="https://raw.githubusercontent.com/TekMonksGitHub/raw/master/APIBOSS_logo.png">
</p>

API Boss
============
API Manager and Developer Portal for JSON REST APIs and SOAP Web Services.

The world's most powerful API Manager with pluggable policies to support any scenarios.

The only API Manager with forward control - allowing management of external APIs used by the organization, not just backend APIs developed in-house. Something that all other API Management tools forgot about. Securing and managing external APIs, in addition to inhouse APIs.

# Features
* Pluggable API Management engine allows managing APIs with rich, complex policies.

* Throttling to prevent DDoS on APIs.

* Rate limiting to ensure policy compliance. 

* Support for JWT tokens with SHA-256 and random salted [Bcrypt](https://en.wikipedia.org/wiki/Bcrypt) to ensure highest level of security possible.

* Built in Node.js runtime for creating new APIs or mashing existing ones

* Integration with [Tekmonks](https://tekmonks.com) AI Analytics platform for GUI dashboards for API Metrics

* Built in Developer Portal for exposing APIs in an API Registry

* Forward API Manager - for managing external third party APIs, Keys and Tokens which are called by the Enterprise.

# Payload checks
The payload checker checks every request to a proxied API before it reaches the backend.

**Schemas.** The JSON body must match the API's OpenAPI schema, which `updateconf` saves in `conf/inputoutput.json`. All JSON schema keywords are supported.
* Every REST API needs a schema. To run one without it, add `noSchema=true` to its entry in `conf/apiregistry.json`, or set `noSchema` to `YES` in `updateconf`. APIs which still need one are logged at startup.
* Fields which are not in the schema are rejected, unless `additionalProperties` is set.
* A schema with an error or an unknown keyword is not saved.

**SQL injection.** Keys and values in the body and the URL query are checked with [libinjection](https://github.com/libinjection/libinjection). Headers are not checked. `conf/payloadchecker.json` sets what happens, and is read at startup.
```json
{
    "sqlInjection": {
        "mode": "log",
        "apis": {
            "/apps/apiboss/orders": {"mode": "block", "exceptFields": ["body.comment", "body.items[].note", "query.q"]},
            "/apps/apiboss/reports": {"mode": "off"}
        }
    }
}
```
* The mode is `log`, `block` or `off`. It starts as `log`, which blocks nothing.
* To turn on blocking, look for `SQL injection found` in the log, add `exceptFields` for the false alarms, then set `block` for one API at a time.

**The backends must be safe on their own.** No filter finds every attack, so each backend must
* use parameterized queries for all SQL, and never join text into it
* use a database account with only the rights it needs - no DDL, no admin rights, and read only where possible

Run `install/install.sh` after an upgrade, to install the NPMs. Run the tests with `npm test` in `backend/apps/apiboss`.
