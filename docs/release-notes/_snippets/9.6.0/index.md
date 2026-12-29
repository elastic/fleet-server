## 9.6.0 [fleet-server-release-notes-9.6.0]



### Features and enhancements [fleet-server-9.6.0-features-enhancements]


* Add support for multiple upgrade artifact source URIs with the new `sources` field in upgrade actions. [#7682](https://github.com/elastic/fleet-server/pull/7682) 
* Add support for OTLP outputs, which Fleet Server delivers to agents as OTel exporter configuration. [#7821](https://github.com/elastic/fleet-server/pull/7821) 
* Add support for the `RESTART` action, which lets Fleet remotely restart an Elastic Agent. [#7894](https://github.com/elastic/fleet-server/pull/7894) 
* Add the `http_server.routes.checkin.limit_max_rate` metric to expose the rate of check-ins rejected at capacity as an autoscaling signal. [#7330](https://github.com/elastic/fleet-server/pull/7330) 
* Add the `http_server.tcp_rejected_rate` metric to signal when Fleet Server rejects requests because it reached its connection limit. [#7499](https://github.com/elastic/fleet-server/pull/7499) 
* Include the agent tags in the per-agent policy so that agents can add them to their events. [#7951](https://github.com/elastic/fleet-server/pull/7951) [#7321](https://github.com/elastic/fleet-server/issues/7321)
* Omit Synthetics inputs that are pinned to other agents from the per-agent policy to reduce the policy size. [#8000](https://github.com/elastic/fleet-server/pull/8000) [#7999](https://github.com/elastic/fleet-server/issues/7999)


### Fixes [fleet-server-9.6.0-fixes]


* Store output API key secrets in `.fleet-secrets` instead of `.fleet-agents`. [#7416](https://github.com/elastic/fleet-server/pull/7416) 
* Clean up output API key secrets that are left unreferenced after an agent update fails. [#7534](https://github.com/elastic/fleet-server/pull/7534) 
* Skip missing secrets in the policy monitor with a warning instead of crash-looping Fleet Server. [#7571](https://github.com/elastic/fleet-server/pull/7571) [#7536](https://github.com/elastic/fleet-server/issues/7536)
* Log Elasticsearch 429 rejections as warnings instead of errors. [#7696](https://github.com/elastic/fleet-server/pull/7696) 
* Refresh the PGP key when `server.pgp.upstream_url` is changed. [#8119](https://github.com/elastic/fleet-server/pull/8119) [#7836](https://github.com/elastic/fleet-server/issues/7836)
* Retry the enrollment write on transient Elasticsearch errors to reduce offline agents that never enrolled. [#7945](https://github.com/elastic/fleet-server/pull/7945) [#7741](https://github.com/elastic/fleet-server/issues/7741)
* Avoid out-of-memory kills when many agents check in right after Fleet Server starts. [#8095](https://github.com/elastic/fleet-server/pull/8095) 
* Substitute secrets for pending actions during check-in. [#8202](https://github.com/elastic/fleet-server/pull/8202) [#8103](https://github.com/elastic/fleet-server/issues/8103)
* Fix Elasticsearch circuit breaker errors when loading policies. [#8255](https://github.com/elastic/fleet-server/pull/8255) [#8147](https://github.com/elastic/fleet-server/issues/8147)
* Fix doubled route metrics and missing request logs when OpAMP is enabled. [#8292](https://github.com/elastic/fleet-server/pull/8292) 
