## 9.5.8 [fleet-server-release-notes-9.5.8]



### Features and enhancements [fleet-server-9.5.8-features-enhancements]


* Update Go to 1.27.4. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 


### Fixes [fleet-server-9.5.8-fixes]


* Stop setting ReportFullState on every OpAMP response. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 

  Fleet Server now sets the OpAMP ReportFullState flag only for a new or replaced
  enrollment and when the agent&#39;s sequence number shows drift. Setting it on every
  response made opamp-go HTTP clients skip their polling interval and check in back
  to back with their full state.
  
* Load only the needed policies from Elasticsearch. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 

  Fleet Server loads only the policies that it needs in its health checks and in static token enrollments instead of all the policies.
* Fail static token enrollments when the token has no policy ID. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 

  Fleet Server rejects enrollments that use a static policy token without a policy_id.
* Fix doubled route metrics and missing request logs when OpAMP is enabled. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 

  When the OpAMP endpoint was enabled, Fleet Server counted each API request two times in the active and total route metrics. Requests that a route limit rejected did not show in the request log or in APM. Fleet Server now counts each request one time and logs and traces rejected requests like other responses.
* Preserve policy updates during initial policy loads. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) [#8275](https://github.com/elastic/fleet-server/issues/8275)

  Fix lost notifications and stale cached policies that can occur during
  long initial policy loads.
  
* Remove local metadata keys that the agent no longer sends. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 
* Dispatch actions only to the Elastic Agents connected to each Fleet Server. [#8360](https://github.com/elastic/fleet-server/pull/8360) [#8499](https://github.com/elastic/fleet-server/pull/8499) 

  Each Fleet Server instance dispatches an action only to the Elastic Agents that are connected to it. In large-scale environments Fleet Server uses less memory and Elastic Agents get actions with less delay.

