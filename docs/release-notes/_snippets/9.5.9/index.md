## 9.5.9 [fleet-server-release-notes-9.5.9]





### Fixes [fleet-server-9.5.9-fixes]


* Return the read error, such as a `429` when Fleet Server has too many pending requests to Elasticsearch, when it cannot read an Elastic Agent during authentication. [#8395](https://github.com/elastic/fleet-server/pull/8395) [#8385](https://github.com/elastic/fleet-server/issues/8385)
* Deliver new actions during concurrent Elastic Agent check-ins, so that agents receive them without delay. [#8394](https://github.com/elastic/fleet-server/pull/8394) [#8393](https://github.com/elastic/fleet-server/issues/8393)
