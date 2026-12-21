## 9.5.9 [fleet-server-release-notes-9.5.9]





### Fixes [fleet-server-9.5.9-fixes]


* Return the read error when Fleet Server cannot read an Elastic Agent. [#8395](https://github.com/elastic/fleet-server/pull/8395) [#8537](https://github.com/elastic/fleet-server/pull/8537) [#8385](https://github.com/elastic/fleet-server/issues/8385)

  When Fleet Server cannot read an Elastic Agent during authentication, it returns the error of the read, for example 429 when it has too many pending requests to Elasticsearch. Elastic Agents get a 403 response only when the agent does not exist or the request uses the API key of another agent.
* Deliver new actions during concurrent Elastic Agent check-ins. [#8394](https://github.com/elastic/fleet-server/pull/8394) [#8537](https://github.com/elastic/fleet-server/pull/8537) [#8393](https://github.com/elastic/fleet-server/issues/8393)

  When an Elastic Agent checks in during action dispatch, Fleet Server includes newly created actions in that check-in. Elastic Agents receive those actions without delay.

