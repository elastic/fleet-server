## 9.6.0 [fleet-server-release-notes-9.6.0]



### Features and enhancements [fleet-server-9.6.0-features-enhancements]


* Add support for multiple upgrade artifact source URIs. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Adds an ordered sources field to upgrade actions for multiple upgrade artifact source URIs. The existing source_uri setting is deprecated but remains supported for backward compatibility.
* Add support for OTLP output. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Adds support for OTLP typed outputs which are delivered to agents as pure otel exporter configuration.
  This includes API key lifecycle when output_permissions is provided for the managed endpoint, and secrets injection into the exporter config.
  
* Add support for the RESTART action. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Fleet Server now recognizes the RESTART action type: it is accepted as a
  valid action during checkin (with no action data, like UNENROLL) and its
  acknowledgement is recorded as an action result. This allows Fleet to
  remotely restart an Elastic Agent.
  
* Expose a checkin capacity-rejection rate metric for use as an autoscaling signal. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Adds a new http_server.routes.checkin.limit_max_rate gauge to the internal
  /stats endpoint. It is a rolling, server-computed rate (rejections/sec) of the
  existing http_server.routes.checkin.limit_max counter, which tracks checkins
  rejected because Fleet Server was at capacity (the per-route concurrency limit
  was reached).
  
  Unlike checkin volume, this counter can only be incremented by Fleet Server
  itself, so it can&#39;t be inflated by a client checking in unusually often. This
  makes the rate a safer signal than raw checkin throughput for driving
  autoscaling decisions elsewhere (e.g. fleet-controller&#39;s EPA configuration).
  
* Add http_server.tcp_rejected_rate metric for connection-cap saturation signalling. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 
* Inject the agent tags into the per-agent policy. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) [#7321](https://github.com/elastic/fleet-server/issues/7321)

  Fleet Server now includes the agent tags in the policy so agents can add
  them to their events.
  
* Omit Synthetics inputs pinned to other agents from the per-agent policy. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) [#7999](https://github.com/elastic/fleet-server/issues/7999)

  Synthetics inputs and streams whose condition is `${agent.id} == &#39;&lt;id&gt;&#39;` for a
  different agent are no longer sent to the requesting agent, reducing policy
  size for scalable Synthetics private locations that shard monitors across
  many agents. Elastic Agent already discarded these inputs at runtime. Inputs
  of any other type are delivered unchanged. Set
  `feature_flags.evaluate_conditions.agent_id: false` to send every input
  unchanged.
  


### Fixes [fleet-server-9.6.0-fixes]


* Store output API key secrets in .fleet-secrets instead of .fleet-agents. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Fleet Server now writes output API key material to .fleet-secrets via the Fleet
  secrets API (POST /_fleet/secret) and stores only a $co.elastic.secret{id} reference
  in .fleet-agents-7. Previously, the raw id:secret string was stored in plaintext in
  outputs.{name}.api_key, which the kibana_system role could read and use to escalate
  privileges to SIEM data stream write access. Retired secrets are deleted from
  .fleet-secrets on ACK. Existing plaintext values continue to work transparently
  until the next key rotation.
  
* Reconcile orphaned output secrets after ambiguous agent update failures. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 
* Gracefully handle missing secrets in policy monitor instead of crash-looping. [#7571](https://github.com/elastic/fleet-server/pull/7571) [#7536](https://github.com/elastic/fleet-server/issues/7536)

  Fleet Server no longer crash-loops when a secret referenced in an agent
  policy&#39;s `secret_references` cannot be found in the Fleet secrets store.
  Previously, any 404 from `GET /_fleet/secret/{id}` was treated as a fatal
  error, causing the entire policy monitor to abort and fleet-server to
  restart indefinitely — taking all agents offline.
  
  Now, a missing secret is logged as a warning and skipped. The policy loads
  without that secret value; affected integration credentials will not be
  substituted (the raw `$co.elastic.secret{id}` placeholder remains), causing
  only that integration to degrade, while fleet-server itself continues
  serving all other agents normally.
  
* Log Elasticsearch 429 rejections at warn level instead of error. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  When Elasticsearch returns a 429 (es_rejected_execution_exception), fleet-server
  was logging it at ERROR level. A 429 is transient backpressure — the agent retries
  on its next check-in — so WARN is the appropriate level.
  
* Refresh PGP key when server.pgp.upstream_url is changed. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 
* Retry enrollment write in sync path to reduce ghost agents. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Transient Elasticsearch errors during agent enrollment could leave ghost agents —
  offline agent records that were never successfully enrolled. Fleet Server now
  retries the enrollment write on these transient errors, reducing the likelihood
  of ghost agents appearing during large-scale enrollment bursts.
  
* Avoid out-of-memory kills when many agents check in right after Fleet Server starts. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  When an agent checked in for a policy that Fleet Server had not cached yet, the
  check-in loaded every policy from Elasticsearch in its own goroutine. Right after
  a start, many agents checking in at once for different policies each ran a full
  load of every policy at the same time, and the memory used by the decoded policies
  could exceed the memory limit of the container and get Fleet Server OOMKilled.
  
  Fleet Server now loads only the policy the agent needs, and agents that ask for the
  same policy while it is being loaded wait for that one load instead of starting
  their own.
  
* Substitute secrets for pending actions during check-in. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  Fleet Server now replaces `$co.elastic.secret{id}` references in action data
  for actions returned by the check-in pending-actions path. Previously, only
  actions delivered through the dispatcher were substituted, so agents that
  received an action while offline or between check-ins got the literal secret
  reference instead of the secret value.
  
* Fix Elasticsearch circuit breaker errors when loading policies. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) [#8147](https://github.com/elastic/fleet-server/issues/8147)

  Fleet Server no longer trips Elasticsearch circuit breakers on clusters
  with many large agent policies. This happened when agents used a policy that
  Fleet Server could not find or when many agents checked in at the same time.
  
* Fix doubled route metrics and missing request logs when OpAMP is enabled. [#8212](https://github.com/elastic/fleet-server/pull/8212) [#7339](https://github.com/elastic/fleet-server/pull/7339) [#8347](https://github.com/elastic/fleet-server/pull/8347) [#8313](https://github.com/elastic/fleet-server/pull/8313) [#8400](https://github.com/elastic/fleet-server/pull/8400) 

  When the OpAMP endpoint was enabled, Fleet Server counted each API request two times in the active and total route metrics. Requests that a route limit rejected did not show in the request log or in APM. Fleet Server now counts each request one time and logs and traces rejected requests like other responses.

