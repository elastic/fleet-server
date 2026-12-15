## 9.5.8 [fleet-server-release-notes-9.5.8]



### Features and enhancements [fleet-server-9.5.8-features-enhancements]


* Update Go to 1.27.4. [#8247](https://github.com/elastic/fleet-server/pull/8247) 


### Fixes [fleet-server-9.5.8-fixes]


* Stop setting the `ReportFullState` flag on every OpAMP response, which made OpAMP HTTP clients check in back to back. [#8197](https://github.com/elastic/fleet-server/pull/8197)
* Load only the needed policies from Elasticsearch for health checks and static token enrollments. [#8224](https://github.com/elastic/fleet-server/pull/8224)
* Fail static token enrollments when the token has no policy ID. [#8224](https://github.com/elastic/fleet-server/pull/8224) 
* Fix doubled route metrics and missing request logs when OpAMP is enabled. [#8276](https://github.com/elastic/fleet-server/pull/8276) 
* Preserve policy updates that arrive during long initial policy loads, so that agents don't remain on outdated policies. [#8277](https://github.com/elastic/fleet-server/pull/8277) [#8275](https://github.com/elastic/fleet-server/issues/8275)
* Remove `local_metadata` keys that Elastic Agent no longer sends from the stored agent document. [#8421](https://github.com/elastic/fleet-server/pull/8421)
* Dispatch actions only to the Elastic Agents connected to each Fleet Server. [#8391](https://github.com/elastic/fleet-server/pull/8391) 

