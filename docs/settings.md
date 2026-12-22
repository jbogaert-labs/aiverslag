# LabSentry — all settings (/etc/aiverslag.env)

*Made with `python -m kern.instellingen --lijst --taal en` (Inzicht 67.0). 644 settings. Source: `aiverslag/kern/instellingen_lijst.py`. Secret = the value never appears in the web interface or an export. Nederlands: [instellingen.md](instellingen.md).*


## OPNsense: API, keys, aliases and logs

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `OPN_URL` | url | `—` | Address of the OPNsense API, e.g. https://192.168.1.1 (optionally with a port). Needed: without this address there is no firewall to analyse. |
| `OPN_KEY` | text · secret | `—` | Key half of the OPNsense API key for reading (dashboards, logs, diagnostics). Required. Inzicht falls back on it for writing and for firmware when there is no separate key. |
| `OPN_SECRET` | text · secret | `—` | Secret half of OPN_KEY. Required, like OPN_KEY. |
| `OPN_KEY_RW` | text · secret | `<OPN_KEY>` | Key of a separate API user that may write: Inzicht buttons (aliases, rules, CrowdSec, Maltrail) and the v1 buttons when OPN_WKEY is missing. Empty = the read key. |
| `OPN_SECRET_RW` | text · secret | `<OPN_SECRET>` | Secret half of OPN_KEY_RW; only used together with OPN_KEY_RW. |
| `OPN_WKEY` | text · secret | `<OPN_KEY_RW>` | Write key for the v1 buttons: Fix (block IP, start service), quarantine, trap and CrowdSec unban. Without OPN_WKEY/OPN_WSECRET, v1 uses OPN_KEY_RW/OPN_SECRET_RW. |
| `OPN_WSECRET` | text · secret | `<OPN_SECRET_RW>` | Secret half of OPN_WKEY; if either is missing, the pair OPN_KEY_RW/OPN_SECRET_RW applies. |
| `OPN_KEY_FW` | text · secret | `<OPN_KEY>` | Key of a separate API user with the right System: Firmware (version, updates and the nightly pkg audit). Empty = the read key, which then needs that right. |
| `OPN_SECRET_FW` | text · secret | `<OPN_SECRET>` | Secret half of OPN_KEY_FW; only used together with OPN_KEY_FW. |
| `OPN_API_USER` | text | `aiverslag` | Name (start of the name) of LabSentry's OPNsense API user: its configuration changes count as own work (low). Note: v1 takes one name, v3 reads a comma list. |
| `CFG_USERS` | list | `—` | Known administrators (OPNsense user names, comma-separated). After the 7-day learning period a configuration change by an unknown user is suspicious; by these names never. |
| `API_CACHE_S` | decimal (s) | `30` | How long the web service reuses an OPNsense API answer before asking again; nothing expires during an analysis run. 0 = ask every time. *(empty = error at startup; invalid = error at startup)* |
| `WAN_IP` | list | `<from OPNsense>` | Your public WAN address(es), comma-separated; empty = read from the WAN interface. For Shodan, own services and topology. Note: without a value the CTI gatekeeper uses a fixed address from the code (ext8). |
| `BLOCK_ALIAS` | text | `AI_Blocklist` | OPNsense alias in which the Fix button 'Block IP' (and the block button in the emergency alert) puts external addresses. A block rule with this alias must exist. |
| `PROTECT_IPS` | list | `—` | Public IP addresses (exact) that are never blocked: not by the Fix button and (since ext47) not by the ⛔ Block button in an emergency alert or the app. Also no CTI lookup or Zenarmor ban proposal. |
| `QUAR_ALIAS` | text | `AI_Quarantaine` | OPNsense alias for devices in quarantine. 'Set up' creates it with floating rules that only allow DNS and DHCP to the firewall and block the rest. |
| `QUAR_H` | decimal (h) | `4` | Duration of a quarantine via the button in the emergency alert or the app; also the default in the Quarantine panel. 0 = until you lift it yourself. *(empty = error at startup; invalid = error at startup)* |
| `HP_ALIAS` | text | `AI_Valstrik` | OPNsense alias with the decoy addresses of the trap (one unused IP per network); 'Set up' creates it with a floating rule that blocks and logs everything to them. |
| `LOG_LIMIT` | number (lines) | `20000` | Number of most recent firewall log lines fetched from OPNsense per run; higher = more visibility with a lot of traffic, but slower. Some checks cut off at 20000. *(empty = error at startup; invalid = error at startup)* |
| `LOG_MODULES` | list | `<LOG_MODULES_EXTRA>` | OPNsense log modules (core) checked every run for errors and warnings. Only used when LOG_MODULES_EXTRA is empty. |
| `LOG_MODULES_EXTRA` | list | `system,audit,configd,lighttpd,crowdsec` | Same as LOG_MODULES, but takes precedence. Only system, audit, resolver, filter, routing, dhcpd, ntpd, configd, lighttpd, portalauth, pkg, dnsmasq, kea and crowdsec count. |
| `LOG_CANDIDATES` | list | `squid/access,squid/cache,clamav/clamd,clamav/freshclam,ci…` | Log sources of plugins (module/name, e.g. squid/access) tested daily; for those that return data, every run reads the new lines (Squid, ClamAV, C-ICAP, VPN, Monit …). |
| `INZ_OPN_VERIFY` | text | `0` | TLS verification of the OPNsense API for all parts: 0 = none, 1 = system CAs, or the path to a CA file (e.g. the firewall's certificate). A path that does not exist gives an error (1.8.4). |
| `INZ_API_TIMEOUT` | number (s) | `30` | Timeout per OPNsense API call of Inzicht and the newer parts (v3–V5); the pf state table gets at least 60 s. The hourly analysis has its own fixed timeouts. |
| `V3_DNS_MIN` | number (min) | `10` | Every how many minutes Inzicht fetches the Unbound DNS query log (Status › DNS Overview). The task runs every 10 min, so the value is rounded up to a multiple of 10. |
| `V3_DNS_LIMIET` | number (queries) | `3000` | Number of DNS queries per requested page; with V3_DNS_PAGINAS the maximum per round. If more comes in, the source status reports that the reading was cut off. |
| `V3_DNS_PAGINAS` | number (pages) | `6` | At most how many pages of DNS queries are read per round. Paging further only happens while the oldest query is still newer than the previous reading. |
| `V3_DNS_DAGEN` | number (d) | `3` | How many days the individual DNS queries of your devices are kept (nightly maintenance). The summaries per domain and per day are kept longer. |
| `V3_FWLOG_MIN` | number (min) | `20` | Every how many minutes the firewall log (Live View) is fetched; rounded up to a multiple of 10 min. |
| `V3_FWLOG_MIN_AFGEKAPT` | number (min) | `10` | Interval for the next round when the previous reading of the firewall log was cut off (full limit and a gap with the round before). Only counts when it is smaller than V3_FWLOG_MIN. |
| `V3_FWLOG_LIMIET` | number (lines) | `1500` | How many firewall log lines are requested per round. If there are more new lines, a gap appears: a warning in the source status and a faster next round. |
| `V3_FWLOG_DAGEN` | number (d) | `14` | How many days the firewall log (summarised per hour by source, destination, port and action) is kept. |

## AI model (Ollama), prompts and context

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `NETWORK_NOTES` | text | `<built-in network description>` | Description of your network that the AI gets as context in every v1 prompt; replaces the built-in text. Your knowledge rules are always added. |
| `OLLAMA` | url | `http://127.0.0.1:11434` | Address of the Ollama server for all AI calls, the self-test, Task manager and the check of the small model. No / at the end. |
| `MODEL` | text | `qwen3.5:9b` | Large AI model in Ollama for the hourly analysis, and for investigation, hunting and chat when INV_MODEL and CHAT_MODEL are empty. Note: the default differs (qwen2.5:7b for hunting, investigation, summary and chat). |
| `MODEL_KLEIN` | text | `qwen3.5:4b` | Small model for simple phases (MODEL_KLEIN_FASES); if it gives no usable answer, again with the large model. Empty = off. Note: without this key the AI analyst takes MODEL. |
| `MODEL_KLEIN_FASES` | list | `categorie-analyse,triage,cti-keuze,dagrapport,geheugen` | Phases that go to the small model. Empty = none. Note: triage is recognised as 'samenvatting', so 'triage' in this list does nothing. |
| `MODEL_KLEIN_PLAKT` | list | `triage,cti-keuze,dagrapport,geheugen` | Phases that stay on the large model anyway when it is already loaded and the small one is not, to save a model switch (10 to 16 s). Empty = always switch. |
| `ANALYSE_BATCH_KLEIN` | number (items) | `5` | At most this many findings per call when the category analysis runs on the small model (ext48): long answers make the small model fail more often, and then the whole question goes again to the large model. 0 = follow ANALYSE_BATCH. |
| `MODEL_KLEIN_FORCE` | on/off | `0` | 1 = never switch the small model off automatically. Otherwise the analysis switches it off permanently once, after 6+ calls, it turns out not to be clearly faster than the large model. *(only 1 = on)* |
| `INV_MODEL` | text | `<MODEL>` | Model for investigation, hunting, status summary and chat (unless CHAT_MODEL), and the large model of the AI analyst (unless V5_ANALIST_MODEL). Empty = MODEL. |
| `CHAT_MODEL` | text | `<INV_MODEL, else MODEL>` | Model for the chat and for the focus and exploration questions of the hunt. Empty = INV_MODEL, and if that is empty too, MODEL. |
| `CHAT_STEPS` | number (steps) | `6` | Maximum number of steps (tool calls plus answer) per chat question, also for focus and exploration questions; in the last step the AI must answer. At least 1. *(empty = error at startup; invalid = error at startup)* |
| `LLM_TIMEOUT` | decimal (s) | `300` | Time limit for one AI call to Ollama, unless the caller passes its own limit (e.g. the briefing). Must be greater than 0: 0 makes every AI call fail. |
| `LLM_KEEP` | text | `65m` | How long Ollama keeps the model loaded after a call (Ollama duration, e.g. 65m or 2h); shorter values of calls are extended to this, so the model stays warm between runs. 0 = off. |
| `LLM_UNLOAD` | on/off | `0` | 1 = unload the model from GPU memory after every hourly run and after a report on demand (behaviour before ext40). 0 = leave it (see LLM_KEEP). Only 1 = on. |
| `LLM_CTX` | number (tokens) | `12288` | Fixed context window (num_ctx) for every Ollama call, so Ollama does not reload the model for varying sizes and a prompt with double num_predict still fits. 0 = every call chooses itself (usually 8192). Default 12288 since ext48. *(empty = error at startup; invalid = error at startup)* |
| `KENNIS_IN_PROMPT` | on/off | `1` | Domain knowledge from the knowledge base and your own infrastructure appended to every AI prompt (hourly run and web service) in which a known pattern or own address occurs. 0 = off. |
| `KENNIS_MAX_TEKENS` | number (characters) | `1400` | Maximum length of that knowledge block in the prompt; longer is cut off at a whole line. |
| `CONTEXT_IN_PROMPT` | on/off | `1` | Measured Inzicht facts about the IPs in an AI prompt (P2P, behaviour change, contact with threat lists, new countries, country and ASN of external IPs) appended to that prompt. 0 = off. |
| `CONTEXT_MAX_TEKENS` | number (characters) | `1100` | Maximum length of that Inzicht context block in the prompt; longer is cut off at a whole line. |
| `L_MAX_TEKENS` | number (characters) | `1200` | Maximum length of the learning context in the prompts of the hourly run: dismissed items, your focus and the AI memory (the focus always goes along). 0 = no limit. *(empty = error at startup; invalid = error at startup)* |
| `V3_GATEWAY` | on/off | `1` | Appends the evidence-checked Inzicht context (incidents, causes, blocked and released devices) to the prompts of summary, Gatekeeper, investigation, hunting, triage and chat. 0 = add nothing. |
| `V3_GATEWAY_MAX` | number (characters) | `1600` | Maximum length of the Inzicht block at the end of the summary prompt, including the fixed urgency rule (± 290 characters); lines that do not fit are dropped. Without that rule at least 400 remains. |
| `V3_MODEL` | text | `<MODEL>` | Ollama model for Inzicht's own AI calls: reassessment of conflicts, incident stories, explanations of blocks and the threat briefing (v4). Empty = the general MODEL. |
| `V3_HERBEOORDEEL` | on/off | `1` | In the hourly run, conflicts that the evidence does not decide go back to the AI in one call; it must cite evidence and may adjust confidence and severity only a little. 0 = no reassessment. |
| `V3_HERBEOORDEEL_MAX` | number (per run) | `4` | At most how many conflicts (most severe first) go into that one reassessment per run. Higher = longer prompt and more AI time. |
| `V3_VERHAAL` | on/off | `1` | At the end of the hourly run the AI writes a short story for new or changed incidents (checked for invented addresses). 0 = off; note: the AI explanation of blocks then disappears too. |
| `V3_VERHAAL_PRIO` | decimal | `4.0` | Only open incidents with at least this priority (severity × confidence / 10) get an AI story. Can be overridden by an adjustment (ext42). |
| `V3_VERHAAL_MAX` | number (per run) | `2` | At most how many incident stories the AI writes per run (one AI call per story). More than 6 has no effect: only 6 incidents are looked at. |
| `V3_BLOK_VERHAAL` | on/off | `1` | At the end of the run the AI explains in 2 or 3 sentences why an own device is blocked and what you should do, only when the state or reason changed. Only works with V3_VERHAAL on. |
| `V3_BLOK_VERHAAL_MAX` | number (per run) | `1` | At most how many blocked devices get a new AI explanation per run. |
| `V3_EXT36` | on/off | `0` | 1 = the older evidence check of ext36 (an extra AI question per run about the high items) stays active. Off by default: Inzicht's evidence judgements replace it. |
| `V5_ROL_TRIAGE` | on/off | `1` | Triage (cleaning up open findings in the hourly run, with AI for doubtful cases) gets its own AI role 'triage' instead of 'samenvatting': own context, prompt log and adjustment fragment. 0 = off. |
| `AI_WACHTER` | on/off | `1` | AI watchdog (ext55): every hourly run first tests whether the AI model answers; without an answer the run continues without AI and all processes skip the model until it is back. 0 = off (the old behaviour). |
| `AI_BREKER_TTL_S` | number (s) | `900` | This long the web service, worker and briefing skip the model after a failed probe or a CUDA error; after that the first one that needs it probes again (one process at a time). The hourly run always probes at its start. |
| `AI_PROBE_S` | number (s) | `60` | Time limit of the AI watchdog's probe: a small question to the large model (with the real num_ctx), plus /api/version and /api/ps. No answer within this time = the model does not answer. |
| `AI_MIN_TPS` | decimal (tok/s) | `8` | Slower than this many tokens per second in the probe = 'too slow' (or 'runs on the CPU' when the model is also not fully in GPU memory): the AI watchdog switches the model off. 0 = do not check the speed. |
| `AI_MIN_VRAM_PCT` | number (%) | `90` | If less of the model is in GPU memory (/api/ps), it runs partly on the CPU: only a warning in Task management, except together with a too low speed (AI_MIN_TPS). |
| `AI_MELD` | on/off | `1` | The AI watchdog notifies via ntfy, Telegram and webhook when the model drops out (with the reason), once as a reminder and when it is back. 0 = only in Task manager. With an active alert policy for this source, ext59 takes over sending (V5_MB_OVERNAME). |
| `AI_MELD_HERINNER_U` | number (h) | `12` | One reminder if the AI model is still off after this many hours. 0 = no reminder. |
| `AI_MELD_PUSH` | on/off | `1` | Alerts of the AI watchdog and the disk watchdog also as push notifications to the devices subscribed in 🔔 Notifications, next to ntfy/Telegram/webhook. 0 = not (ext60). |

## Hourly analysis: investigation, hunting, triage and retention

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `INTERNAL_IGNORE` | list | `—` | Internal IPs or subnets (CIDR, comma-separated) that the v1 detections ignore: internal scans, correlation, risk score per device, hunting and the behaviour detectors. |
| `BEWAAR_TRIAGE_D` | number (d) | `120` | Days the triage log (which items were cleaned up, lowered or escalated) is kept. Cleaned daily by the 10-minute task (from 3 am); 0 = never. |
| `BEWAAR_ACTIONS_D` | number (d) | `365` | Days the log of executed actions (Fix buttons, CrowdSec unban) is kept; 0 = never clean up. |
| `BEWAAR_STATS_D` | number (d) | `180` | Days the v1 measurement series (counts per run for trends and normal levels) are kept; 0 = never clean up. |
| `BEWAAR_CTI_D` | number (d) | `180` | Days the CTI lookup log is kept; 0 = never. Keep at least 31: the monthly CTI budget is counted in this log. |
| `BEWAAR_SCHRIJFLOG_D` | number (d) | `365` | Days the web service's write log (every write action with IP and user agent) is kept; 0 = never clean up. An invalid value = 365. |
| `RUN_TARGET_MIN` | decimal (min) | `12` | Target duration of the hourly analysis (ext50: default 12 instead of 10). The work factor (ADAPT) steers the AI work towards this target, and the deep dive uses the time that remains until here. *(empty = error at startup; invalid = error at startup)* |
| `RUN_MAX_MIN` | decimal (min) | `15` | Ceiling of the hourly analysis (ext50): hunting, exploration, investigation and deep dive start nothing more after this ceiling minus RUN_RESERVE_S; the self-test warns above it. 0 = no ceiling. Never lower than RUN_TARGET_MIN. |
| `RUN_NALOOP_S` | number (s) | `120` | Hard limit of the hourly analysis (ext55): after the ceiling (RUN_MAX_MIN) an AI call of the run may still run this many seconds, after that none at all; the run continues without AI. |
| `AI_RUN_TIMEOUT_S` | number (s) | `180` | Time limit of one AI call in the hourly analysis (ext55), next to LLM_TIMEOUT: the smallest applies. 0 = only LLM_TIMEOUT and the hard limit (RUN_MAX_MIN + RUN_NALOOP_S). It does not apply outside the analysis. |
| `RUN_RESERVE_S` | number (s) | `120` | Time kept free before the ceiling (RUN_MAX_MIN) and the target for the summary, the memory and the tasks after the run (ext50). |
| `RUN_GROEI_MAX` | decimal | `2` | How far the work factor may grow above 1 after short runs (ext50): hunt leads, follow-up, exploration, the number of investigations and their time budget up to this many times the configured value. 1 = never more than configured; at most 3. |
| `ADAPT` | on/off | `1` | Work factor (ext50; formerly only a brake): after a run shorter than 0.85× RUN_TARGET_MIN the AI work (hunting, exploration, investigation) grows up to RUN_GROEI_MAX, after a run longer than 1.15× it shrinks (to 25%). Only 1 = on; otherwise the configured values apply. *(only 1 = on)* |
| `RUN_INHAAL_U` | number (h) | `24` | How many hours of firewall log the first analysis after a standstill (server off, failed analyses) still catches up on. If the standstill was longer, the self-test says how many hours were not assessed. At least 3. |
| `RUN_VERVAL_MIN` | number (min) | `60` | After this many minutes a leftover 'analysis running' marker (after a crash) no longer counts, so the buttons and the worker do not keep waiting. |
| `FIRST_WINDOW_H` | number (h) | `1` | How many hours the very first analysis looks back. After that every run looks back to the previous successful run, with a maximum of RUN_INHAAL_U hours. *(empty = error at startup; invalid = error at startup)* |
| `PREFETCH_THREADS` | number (connections) | `6` | Number of parallel connections with which the run fetches all OPNsense data at once at the start. Higher = faster, but heavier for the firewall. At least 1. *(empty = error at startup; invalid = error at startup)* |
| `ANALYSE_BATCH` | number (items) | `10` | Number of findings per AI call in the category analysis (at most 25 per category). Higher = fewer calls, but longer prompts. *(empty = error at startup; invalid = error at startup)* |
| `ANALYSE_EXISTING` | number (items) | `5` | How many existing open items of the category (most important first, at most 20) the AI gets per call to reassess if needed. 0 = none. |
| `ANALYSE_SKIP_STABIEL` | on/off | `1` | Do not have stable low items (same title, already explained, still seen in the last 26 hours) reassessed by the AI every run. Only 1 = on. *(only 1 = on)* |
| `CAP` | number (items) | `20` | Maximum number of items per category; above it the least important are dropped (severity, action needed, new, recently seen, count). At least 1: 0 erases everything every run. *(empty = error at startup; invalid = error at startup)* |
| `HUNT` | on/off | `1` | AI hunting in every hourly run: look for leads itself (new ports, fixed rhythms, risky ports …) and investigate them. Off also stops the focus questions and exploration. Only 1 = on. *(only 1 = on)* |
| `HUNT_BUDGET_S` | number (s) | `1500` | Time budget for hunting per run (from the start of the investigation phase); after that no new leads and a running investigation must conclude. Minimum 300; the work factor (ADAPT) scales it. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_LEADS` | number (per run) | `5` | How many new leads the hunt investigates per run (highest score first). Minimum 2; the work factor (ADAPT) scales it. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_FOLLOW` | number (per run) | `4` | How many running hunt investigations (open or confirmed) are looked at again per run. Minimum 2; the work factor (ADAPT) scales it. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_STEPS` | number (steps) | `5` | Maximum number of AI steps per lead (a tool call or the conclusion); in the last step the AI must decide. At least 1. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_MISLUKT_S` | number (s) | `21600` | Waiting time for a hunt lead whose AI answer was unusable twice (ext48), multiplied by the number of times (at most 4×). After that the hunt tries it again. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_ONVERANDERD_S` | number (s) | `21600` | An open hunt hypothesis whose facts did not change substantially (numbers of the same order, same ports) only goes back to the model after this many seconds (ext49). 0 = every hour, as before ext49. *(empty = error at startup; invalid = error at startup)* |
| `HUNT_WINDOW_H` | decimal (h) | `2` | How many hours of firewall log the hunt searches for leads (new ports, fixed rhythms, risky ports, allowed inbound traffic). *(empty = error at startup; invalid = error at startup)* |
| `HUNT_THINK` | on/off | `0` | 1 = for the mandatory final conclusion of a hunt investigation a qwen3 model may 'think' first (up to 2500 instead of 800 tokens). Slower. Only 1 = on. *(only 1 = on)* |
| `HUNT_TOOLS` | list | `fw,fw_ip,fw_zoek,states,dns,dnsq,crowdsec,cs_alerts,zenar…` | Tools described to the AI in the hunt (shorter prompt); not a block. Extensions add syslog, proxmox, zabbix, service log, squid, zenx, device and threat themselves. No spaces. |
| `JACHT_HERCHECK_H` | decimal (h) | `6` | A running hunt investigation about an IP is only looked at again within this many hours after the previous check if that IP reappeared in the firewall log in the meantime. *(empty = error at startup; invalid = error at startup)* |
| `EXPLORE_EVERY` | number (runs) | `6` | The exploration (the AI comes up with its own investigation questions and works them out) runs every so many runs; 1 = every run. Note: the default differs (the code first says 2, but without your own value 6 applies). *(empty = error at startup; invalid = error at startup)* |
| `EXPLORE_N` | number (questions) | `3` | How many of the (at most 6) questions the exploration works out per turn. The work factor (ADAPT) scales it (at most 6). *(empty = error at startup; invalid = error at startup)* |
| `LEARN_EVERY` | number (runs) | `4` | The AI memory (lessons about what is normal, recurring patterns and decisions) is updated every so many runs; 1 = every run. *(empty = error at startup; invalid = error at startup)* |
| `INV_AUTO` | on/off | `0` | 1 = after the hunt, the hourly analysis also investigates open items automatically with the AI (up to INV_MAX, within INV_BUDGET_S). Otherwise only via the Investigate button. Only 1 = on. *(only 1 = on)* |
| `INV_MAX` | number (per run) | `8` | Maximum number of investigations of open items per run with INV_AUTO=1. Since ext50 the hunt no longer counts; the work factor (ADAPT) scales it. *(empty = error at startup; invalid = error at startup)* |
| `INV_BUDGET_S` | number (s) | `1500` | Time budget for automatic investigation per run, counted from the start of the investigation phase (hunt included); the work factor (ADAPT) scales it and RUN_MAX_MIN limits it. With the Investigate button: after this time the next round must judge. *(empty = error at startup; invalid = error at startup)* |
| `VERDIEPING` | on/off | `1` | After hunting and investigation, the time until the target (RUN_TARGET_MIN) goes to a second opinion on new heavy judgements and a correlation analysis (ext50). A task only starts if it still fits before the target. Only 1 = on. *(only 1 = on)* |
| `VERDIEP_TWEEDE_MAX` | number (per run) | `4` | How many new heavy judgements (high, or medium with action needed) per run get a second opinion: a critical second analyst (with 'thinking') that may confirm the judgement or weaken it one step, never make it heavier. 0 = none. |
| `VERDIEP_TWEEDE_H` | number (h) | `6` | An item gets at most one second opinion per this many hours. |
| `VERDIEP_DENKEN` | on/off | `0` | The second opinion with 'thinking' (qwen3): more thorough but ~3,000 tokens per call (5 to 6 min per run on 21/11). Only 1 = on; off by default (ext60). *(only 1 = on)* |
| `VERKEN_MAX_H` | number (h) | `6` | The exploration (self-made investigation questions) only runs if the open items changed since the previous exploration, or if that is older than this many hours (ext60). |
| `VERDIEP_VERBANDEN` | on/off | `1` | One AI question per run about all open heavy findings and hunt hypotheses together: which belong to the same incident? Each link becomes an item in Investigation & links, never heavier than its heaviest member; skipped when nothing changed. Only 1 = on. *(only 1 = on)* |
| `VERDIEP_RONDGANG_MAX` | number (per run) | `6` | If there is time left until the target (RUN_TARGET_MIN) after second opinion and links, this many older open heavy findings per run get a second opinion, the longest not re-examined first. An item drops at most one step this way. 0 = none. |
| `VERDIEP_RONDGANG_H` | number (h) | `24` | In the review round an item is re-examined at most once per this many hours. |
| `INV_ROUNDS` | number (rounds) | `3` | Maximum number of AI rounds per investigation; per round the AI may ask for up to 3 extra lookups, in the last round it must judge. At least 1. *(empty = error at startup; invalid = error at startup)* |
| `INV_PREDICT` | number (tokens) | `1500` | How many tokens the model may write per investigation answer. Too low = cut off (then once again with double). *(empty = error at startup; invalid = error at startup)* |
| `INV_COOLDOWN_H` | number (h) | `3` | An item is only investigated automatically again after this many hours (double for low), unless the number of events doubled in the meantime. *(empty = error at startup; invalid = error at startup)* |
| `INV_SKIP` | list | `hd:,ntp:,cert:,up:,cpu:,inv:,aud:cfg,svc:,csx:,disk:,mem,…` | Start of item keys that automatic investigation skips (status items without a threat, such as svc:, disk:, sys:). No spaces; empty = skip nothing. |
| `TRIAGE_LAAG_H` | decimal (h) | `2` | Triage erases low items without 'action needed' once they have existed this many hours, unless the investigation found them suspicious or malicious. *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_MID_H` | decimal (h) | `4` | Medium items without 'action needed', older than this many hours and with fewer than TRIAGE_MID_EV events in the last run, are lowered to low by triage. *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_MID_EV` | number (events) | `20` | Limit for that lowering: only medium items with fewer events than this in the last run become low. *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_LLM_N` | number (per run) | `8` | How many doubtful cases triage presents to the AI per run (erase, keep or escalate). 0 = no AI triage. *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_LEER_N` | number | `3` | Learned noise: an item that cleanup erased or lowered this many times (and never escalated) is cleaned up immediately from now on. 0 = off (ext63). *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_LEER_D` | number (days) | `14` | Over how many days of cleanup history learned noise counts (ext63). *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_LEER_SUPPRESS_H` | number (h) | `168` | This long an item erased as learned noise stays away (ext63). *(empty = error at startup; invalid = error at startup)* |
| `TRIAGE_SUPPRESS_H` | number (h) | `24` | An item erased by triage does not come back for this many hours. An approved adjustment can set this between 1 and 72. *(empty = error at startup; invalid = error at startup)* |
| `SUPPRESS_H` | number (h) | `6` | An item you dismiss does not come back for this many hours; if you dismiss the same non-high item again, 4× longer each time (max. 7 days). *(empty = error at startup; invalid = error at startup)* |
| `STALE_LAAG_H` | number (h) | `3` | A low item disappears this many hours after it was last seen (double with 'action needed'). Whole hours only. *(empty = error at startup; invalid = error at startup)* |
| `STALE_MIDDEN_H` | number (h) | `12` | A medium item disappears this many hours after it was last seen (double with 'action needed'), but at the latest after STALE_H. Whole hours only. *(empty = error at startup; invalid = error at startup)* |
| `STALE_HOOG_H` | number (h) | `48` | A high item disappears this many hours after it was last seen (double with 'action needed'); also the upper limit for every open item. Note: the default differs (48 per severity, 72 as upper limit). Whole hours. *(empty = error at startup; invalid = error at startup)* |
| `STALE_H` | decimal (h) | `24` | Upper limit for open items that are not high (mainly hunt results): gone this many hours after last seen. Low and medium items usually disappear earlier via STALE_LAAG_H and STALE_MIDDEN_H. *(empty = error at startup; invalid = error at startup)* |
| `BEWIJS` | on/off | `1` | Old evidence check: the AI tests every high item against the raw facts, not substantiated = medium. Replaced by the v3 judgements since Inzicht 38: only works with V3_EXT36=1. Only 1 = on. *(only 1 = on)* |
| `BEWIJS_MAX` | number (per run) | `10` | At most how many high items that old evidence check examines per run (in one AI call). Only relevant with V3_EXT36=1. *(empty = error at startup; invalid = error at startup)* |
| `RISK_MIN` | number (points) | `15` | Risk score per internal device over all open alerts (high 10, medium 4, low 1, +3 with action needed): from this score and at least 2 alerts, 'Risk device' follows (high from 30). Only the top 5. *(empty = error at startup; invalid = error at startup)* |

## Detections: traffic, DNS, devices and behaviour

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `OWN_DNS` | list | `—` | IP addresses of your own DNS servers: traffic to them does not count as DNS bypass, and reverse DNS (PTR) asks these servers (max. 3) instead of the system resolver. |
| `VLAN_BEHEER_POORTEN` | list | `22,80,443,8443,4443` | Ports on the firewall itself that count as management (GUI/SSH) in the VLAN policy; traffic to them from a network without management rights is a violation. |
| `VLAN_STATES_MAX` | number (per run) | `8000` | Maximum number of active connections (pf states) the VLAN check fetches per run; higher = more complete with a lot of traffic. *(empty = error at startup; invalid = error at startup)* |
| `MIN_BLOCKS` | number (blocks) | `20` | An external IP only gets its own firewall item (blocks or port scan) from this many blocked log lines in the analysis window; for internal devices 5 applies. *(empty = error at startup; invalid = error at startup)* |
| `AGG_MIN` | number (IPs) | `3` | From this many external IPs with blocked traffic (port scan or many blocks), their items are merged into one item 'External scans'. Fewer = each IP separately. *(empty = error at startup; invalid = error at startup)* |
| `DNS_MAL_RE` | regex | `mal\|phish\|threat\|abuse\|ransom\|botnet\|c2\|urlhaus\|s…` | Pattern (case-insensitive) on the name of the Unbound blocklist: a blocked query from such a list counts as malware/phishing (high from 5 queries). Empty = every blocklist counts. |
| `DNSQ_NX` | number (domains) | `20` | From this many different domains answered NXDOMAIN (does not exist) per device in one run an alert follows: wrong setting or DGA malware. Reverse DNS (in-addr.arpa) becomes low. *(empty = error at startup; invalid = error at startup)* |
| `DNSQ_RND` | number (domains) | `5` | From this many random-looking domain names (first part ≥ 14 characters, with digits, high entropy) per device in one run the alert 'random-looking domain names' (DGA) follows. *(empty = error at startup; invalid = error at startup)* |
| `DGA_BENIGN` | regex | `(epicgames\|cloudfront\|akamai\|amazonaws\|googlevideo\|g…` | Known services and CDNs (case-insensitive): no DGA or DNS tunnel alert and no Zenarmor beaconing for these names. Empty = everything counts as known. |
| `DNS_TOP_DELTA` | number (queries) | `300` | If the number of queries to a domain from the Unbound top 10 rises by at least this much since the previous run, an alert follows (low): possibly a device asking in a loop. |
| `DNS_TOP_FACTOR` | number | `3` | A domain that is always asked a lot is normal after 3 runs: it only comes back when it is this many times more than its normal level (ext63). |
| `INTBLK_MIN` | number | `5` | From this many blocks of one internal device per run an item 'Internal device is being blocked' (low) appears (ext63). *(empty = error at startup; invalid = error at startup)* |
| `INTBLK_POORTEN` | number | `10` | From this many different ports that item is medium: the device is searching or scanning, rather than your VLAN rules simply working (ext63). *(empty = error at startup; invalid = error at startup)* |
| `INTBLK_DOELEN` | number | `15` | From this many different destinations the item 'Internal device is being blocked' is medium (ext63). *(empty = error at startup; invalid = error at startup)* |
| `DNS_TUNNEL_SUBS` | number (subdomains) | `30` | From this many unique subdomains (on average ≥ 20 characters) to one domain per device in one run 'possible DNS tunnel' follows; 20 TXT queries are enough too. Names from DGA_BENIGN are dropped. *(empty = error at startup; invalid = error at startup)* |
| `DOH_IPS` | list | `1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,2…` | IPs of public DoH resolvers: allowed traffic to port 443 of these counts as DNS bypass (DoT and external port 53 always count). Inzicht uses its own fixed list. |
| `BEACON_SKIP` | regex | `(apple\|icloud\|google\|gstatic\|googleapis\|microsoft\|w…` | Domains (case-insensitive) that never go to the AI hunt as DNS beaconing (asking with a fixed rhythm), e.g. time, update and cloud services. Empty = no beaconing lead at all any more. |
| `NEWDOM_MIN` | number (domains) | `25` | If a known device asks at least this many domains it never asked before in one run, the AI hunt gets a lead (no alert). Only after the learning period GEDRAG_LEER_DAGEN. *(empty = error at startup; invalid = error at startup)* |
| `GEDRAG_LEER_DAGEN` | number (d) | `3` | Learning period for 'new domains': a device only gives such a lead when its DNS history is older than this. Night activity uses a fixed 7 days. Not the same as INZ_GEDRAG_LEER_DAGEN. *(empty = error at startup; invalid = error at startup)* |
| `LAT_MIN_DST` | number (addresses) | `10` | Lateral movement: from this many internal addresses (another /24 network or a management port such as SSH, SMB, RDP) that one internal device tries in one run, an alert follows; also with ≥ 10 attempts on management ports to ≥ 3 addresses. *(empty = error at startup; invalid = error at startup)* |
| `NIGHT_MIN_CONN` | number (connections) | `30` | If a device (known for at least 7 days) is active between 11 pm and 6 am in an hour in which it was never active before, with at least this many connections to the internet, the AI hunt gets a lead. *(empty = error at startup; invalid = error at startup)* |
| `AUTH_FAIL_MIN` | number (attempts) | `5` | From this many failed logins (GUI/SSH, from the OPNsense logs) from one IP in one run an alert follows; high if the IP is internal or with 20 or more. *(empty = error at startup; invalid = error at startup)* |
| `P2P_MIN` | number (IPs) | `5` | If a device contacts at least this many different IPs from the CrowdSec blocklist in one run, without a hit on a malware/C2 list, it counts as P2P/BitTorrent: at most medium, remembered for 30 days. *(empty = error at startup; invalid = error at startup)* |
| `P2P_DEVS` | list | `—` | Internal IP addresses that always count as a P2P/BitTorrent device: their contact with IPs from the CrowdSec blocklist stays at most medium. Empty = only recognised automatically (P2P_MIN). |
| `APP_LEER_DAGEN` | decimal (d) | `7` | This many days of hourly profile a device needs before 'active at an unusual hour' and 'much more upload than normal'. Only the last 3 weeks count: above ± 21 those alerts never come. *(empty = error at startup; invalid = error at startup)* |
| `APP_UUR_MIN` | number (connections) | `150` | Minimum number of connections in one hour for 'active at an unusual hour' (an hour in which the device was active on at most 10 % of the days over the past 3 weeks). *(empty = error at startup; invalid = error at startup)* |
| `APP_UP_MIN_MB` | decimal (MB) | `500` | From this much upload by one device since the previous run the analysis looks at 'much more upload than normal'; an alert only follows at more than 10× its normal upload over those hours (median of 3 weeks). *(empty = error at startup; invalid = error at startup)* |
| `APP_BEWAAK_H` | decimal (h) | `2` | A device you set to 'monitor' in Devices and that has not been seen for this long gets an 'offline' alert (medium). *(empty = error at startup; invalid = error at startup)* |
| `APP_NIEUW_MIN` | number (times) | `5` | An app (according to Zenarmor) only counts as a 'new app' for a device if Zenarmor saw it at least this often since the previous run; only for devices whose apps have been followed for 3 days. *(empty = error at startup; invalid = error at startup)* |
| `ZX_H` | decimal (h) | `6` | How many hours of Zenarmor extras (beaconing, uploads, inbound traffic, DNS servers) the AI tools, the hunt leads and the DNS bypass item look at. The alerts themselves only look since the previous run. *(empty = error at startup; invalid = error at startup)* |
| `ZX_UP_MB` | decimal (MB) | `300` | From this much upload by one device to one destination since the previous run the alert 'large upload' follows: medium, or low for known services (ZX_UP_OK). *(empty = error at startup; invalid = error at startup)* |
| `ZX_UP_OK` | regex | `(backblaze\|b2\|wasabi\|amazonaws\|s3\.\|googleapis\|driv…` | Destinations (host name, case-insensitive) that count as a known cloud, backup or streaming service: a large upload there becomes low, without action. Empty = every destination counts as known. |
| `ZX_RISK_CTY` | list | `russia,russian federation,china,north korea,iran,belarus` | Countries (English names as Zenarmor gives them; case does not matter): if a device talks to such a country for the first time, it becomes medium instead of low. Empty = always low. |
| `ZX_CTY_LEARN_D` | decimal (d) | `3` | Learning period from the first run for 'talks to country X for the first time': during this time countries per device are only remembered, without alerts. *(empty = error at startup; invalid = error at startup)* |
| `V3_DGA_GRENS` | decimal | `0.62` | From which randomness score (0–1) a domain name counts as DGA-like. Lower = more domains suspicious (more false alarms), higher = stricter. Can be overridden by an adjustment (ext42). |
| `V3_DGA_MIN` | number (per hour) | `6` | Minimum number of DGA-like domains from one device in 1 hour (at least half of them NXDOMAIN) for a DGA detection. Can be overridden by an adjustment (ext42). |
| `V3_NX_MIN` | number (per hour) | `25` | Minimum number of different NXDOMAIN domains from one device in 1 hour for an NXDOMAIN wave (also ≥ 40 queries and ≥ 30 % of its domains). Can be overridden by an adjustment (ext42). |
| `V3_TUNNEL_UNIEK` | number (per hour) | `150` | Minimum number of unique subdomains of one domain per device in 1 hour (on average ≥ 20 characters) for a DNS tunnel detection. Can be overridden by an adjustment (ext42). |
| `V3_DNS_LEER_DAGEN` | number (d) | `7` | Learning period from the first stored DNS query: during this time Inzicht does not yet look for periodic DNS requests (beacons), because at the start every domain is new. |
| `V3_MAILSERVERS` | list | `—` | IP addresses of own mail servers (comma-separated) that may send mail directly on port 25: no spambot detection and not counted in the proposal to block outbound SMTP. |
| `V3_SCAN_UIT` | number (addresses) | `40` | From this many new internet addresses on the same port within 30 min Inzicht reports that a device is scanning the internet (worm). Web, DNS, NTP and P2P do not count. Can be overridden by an adjustment (ext42). |
| `V3_EXFIL_MB` | decimal (MB) | `50` | Upload in one hour from which a device is checked for exfiltration; the upload must also be far above its normal hourly use. Can be overridden by an adjustment (ext42). |

## Evidence, incidents and blocks (v3)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V3_HOOG_PRIO` | decimal | `5.6` | Priority (severity × confidence / 10) from which something is high: report items (if severity ≥ 7), incidents (network score, monthly report, quarantine proposal) and block advice 'keep'. An adjustment (ext42) can override this. |
| `V3_MIDDEN_PRIO` | decimal | `2.5` | Priority from which something is medium (report items also with severity ≥ 8 and confidence ≥ 4; incidents in network score and monthly report). Keep it below V3_HOOG_PRIO. An adjustment (ext42) can override this. |
| `V3_VERHOGEN` | on/off | `1` | The evidence check may raise the severity of a report item (to medium: confidence ≥ 6; to high: ≥ 8 and 2 independent sources). 0 = do not raise, except low → medium when the evidence indicates high. |
| `V3_STABIEL` | on/off | `1` | Stable severity (ext51): if an item is still at the severity the evidence check wrote back itself, it continues to calculate with the previous base severity (from the AI or the collector). Without this the severity of some items jumped back and forth every run. |
| `V3_HYSTERESE` | number (points) | `0.8` | An outcome of the evidence check right at the limit (V3_HOOG_PRIO, V3_MIDDEN_PRIO) stays until the priority (severity × confidence / 10) is this many points past it. 0 = no hysteresis. |
| `V3_ACTIE` | on/off | `1` | If the evidence check in the AI run sets a report item back to low with confidence ≤ 3, the 'action needed' marker goes off too. 0 = that marker stays. |
| `V3_BEWIJS_MAX` | number (pieces) | `30` | How many pieces of evidence per judgement are kept (and shown); first the strongest piece from each source, at most 4 per source. Higher = more complete, but a larger database. |
| `V3_SIGNAAL_PRIO` | decimal | `2.0` | Minimum priority with which an assessed report item with a threat claim counts as a signal for an incident; detections need 75 % of this. Can be overridden by an adjustment (ext42). |
| `V3_INCIDENT_PRIO` | decimal | `3.0` | An incident arises when the signals of a device reach this priority and V3_INCIDENT_VERTROUWEN (or with ≥ 2 attack phases with confidence ≥ 3). Can be overridden by an adjustment (ext42). |
| `V3_INCIDENT_VERTROUWEN` | decimal | `4.0` | Minimum confidence (0–10) that the signals of a device must reach together with V3_INCIDENT_PRIO for an incident. Can be overridden by an adjustment (ext42). |
| `V3_TOEGANG_PRIO` | decimal | `4.5` | An incident with only the access phase (got in, without follow-up) needs at least this priority; below it, it is background noise from scanners. Can be overridden by an adjustment (ext42). |
| `V3_SYMPTOOM_UUR` | number (h) | `3` | Report items not seen for longer than this many hours (relative to the most recent item) no longer count as an active symptom in the cause analysis. |
| `V3_CPU_IDLE_MIN` | decimal (%) | `8` | If the firewall CPU has less free capacity than this percentage in 2 of the last 3 measurements, overload becomes a symptom in the cause analysis. |
| `V3_SERVFAIL_MAX` | decimal (%) | `5` | If the share of SERVFAIL answers from Unbound in the last 2 measurements is at least this percentage, that becomes a symptom in the cause analysis. |
| `V3_BLOKKADES` | on/off | `1` | Looks in the 10-minute task for which own devices are blocked (pf tables, CrowdSec, Maltrail, quarantine, rules), with why and advice. 0 = off: the Blocked list is no longer updated. |
| `V3_BLOK_MIN` | number (min) | `10` | Every how many minutes the pf tables (block lists) are checked for own devices via the OPNsense API; rounded up to a multiple of 10 min. |
| `V3_BLOK_MIN_POGINGEN` | number (attempts) | `20` | An own device appears in the list as partly blocked when one firewall rule stopped at least this many of its connections in 24 h. Lower = more devices in the list. |
| `V3_REGELS_LEZEN` | on/off | `1` | Reads the firewall rules live via the API (at most every hour) to see which block list really stops a device. 0 = only from the newest config backup. |
| `V3_ACTIES` | on/off | `1` | Buttons to release an own device (remove it from a pf table, lift a CrowdSec ban, exception in Maltrail) via the OPNsense API. 0 = emergency brake: all buttons and keeping-free off; you still see why. |
| `V3_REGELS` | on/off | `0` | 1 = Inzicht may disable a block rule or create a pass rule as an exception with a button. Also needs V3_ACTIES=1 and an API key with the right Firewall: Rules. |
| `V3_VRIJ_DAGEN` | number (d) | `30` | A release lasts this long: the AI learns it may not have the device blocked again without new, strong evidence, and Inzicht keeps it out of BlocklistMaltrail. |
| `V3_VRIJHOUDEN` | on/off | `1` | Loop in the web service that keeps removing released devices from BlocklistMaltrail (Maltrail puts them back until midnight), unless the evidence says 'keep'. Also needs V3_ACTIES=1. |
| `V3_VRIJHOUDEN_S` | number (s) | `60` | Every how many seconds the keep-free loop removes released devices from BlocklistMaltrail again (minimum 20 s). |
| `V3_BEHEER_AAN` | on/off | `1` | Management devices (your Proxmox nodes, Zabbix, ClusterForge, this server) no longer get an incident signal for the claims that belong to their role; C2, malware, phishing and list IPs keep counting. 0 = off (ext58). |
| `V3_BEHEER` | text | `—` | Own management devices with their allowed claims: "10.0.0.14=scan_intern,lateraal; 10.0.5.0/24=gedrag". Claims: scan_intern, lateraal, spam, exfiltratie, gedrag, nieuwe_app, beacon (ext58). |
| `V3_BEHEER_ALIASSEN` | text | `Proxmox_nodes=spam,scan_intern,lateraal` | OPNsense aliases whose addresses are management devices, with their claims; read only via the API. "geen" = no aliases (ext58). |
| `V3_BEHEER_NAMEN` | text | `nginx,haproxy,traefik,caddy,npm,proxy,reverseproxy=scan_i…` | Devices recognised by a word in their name, alias or description, with their claims. By default: reverse proxies talk to many internal backends and no longer raise an internal-scan or lateral-movement incident for that; C2, malware and blocklisted IPs still count. "geen" = off. |
| `V3_BEHEER_TTL_U` | number (h) | `6` | Every how many hours the content of those aliases is fetched again; if that fails, the previous content stays valid (ext58). |
| `V3_BEHEER_ZELF` | on/off | `1` | This server itself may scan internally and make new internal connections (discovery, monitoring). 0 = this server counts normally too (ext58). |
| `V3_BEHEERDERS` | list | `—` | User names of administrators (comma-separated) next to root, aiverslag and OPN_API_USER: their logins and changes count as own management, not as suspicious. |

## Inzicht: the 10-minute task, enrichment and scans (v2)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `INZ_STROOM` | on/off | `1` | Let the 10-minute task use the OPNsense API. 0 = no traffic measurements (pf states) and also no DNS/firewall log, ARP or pf tables via the API; the exposure map then reports no unused forwards. |
| `INZ_INTERVAL` | number (min) | `10` | Minutes between two traffic measurements. The timer runs every 10 min: higher skips rounds, lower has no effect. Also used to calculate upload per hour; minimum 1. |
| `INZ_STATES_MAX` | number (states) | `8000` | Maximum number of pf states (connections) Inzicht fetches per measurement; if there are more, the rest is not looked at. Higher = more complete, but heavier for firewall and task. |
| `INZ_DEADLINE_S` | decimal (s) | `600` | Soft deadline per round of the 10-minute task: after it only the essential steps run, the rest (geo, v4 feeds, outlook, maintenance …) moves to the next round. 0 = no deadline. |
| `INZ_LEER_DAGEN` | number (d) | `7` | Learning period from the first measurement: new countries, internal connections and apps count as normal during this time. A device must also be known this long for 'first traffic with country X'. |
| `INZ_GEDRAG_LEER_DAGEN` | number (d) | `4` | This many days of history a device needs before Inzicht calculates a behaviour change score (until then: learning). Not the same as GEDRAG_LEER_DAGEN. |
| `P2P_MIN_PEERS` | number (peers) | `25` | From this many external peers on high ports in one measurement (or with BitTorrent ports) a device counts as P2P: no 'new country/network', dampened in the risk score. Maltrail: this many outbound IPs in 24 h. |
| `INZ_SCAN_DOELEN` | number (addresses) | `12` | Internal scan: if one device connects to at least this many internal addresses in other VLANs within one measurement, Inzicht notes a possible scan (also via INZ_SCAN_POORTEN). |
| `INZ_SCAN_POORTEN` | number (ports) | `25` | Internal scan: from this many different address + port combinations in other VLANs within one measurement Inzicht notes a possible scan (also via INZ_SCAN_DOELEN). |
| `RISICO_HALF_DAGEN` | decimal (d) | `7` | Half-life of the evidence in the risk score per device (0–100, last 30 days): after this many days an event counts half. Lower = forget old things faster. |
| `INZ_VOORSPEL_DAGEN` | number (d) | `60` | Outlook: if a metric (disk, states …) threatens to reach its limit within this many days, a forecast appears (within 30 days as a warning). |
| `INZ_DIGEST_UUR` | number (hour of the day) | `7` | Hour at which 'What changed today?' is recorded; the overview covers the 24 hours up to this hour. Only in the window, no alert. |
| `INZ_CONFIG` | path | `<newest config.xml from the config backups>` | Fixed path to an OPNsense config.xml that Inzicht reads (forwards, WAN rules, VPN, subnets) instead of the newest daily copy. If the file does not exist, the newest copy is used anyway. |
| `INZ_GEO` | on/off | `1` | Keep local country and ASN databases (DB-IP Lite monthly, iptoasn weekly; free, no key). 0 = download nothing more; what is already there stays in use. |
| `INZ_GEO_URL` | url | `https://download.db-ip.com/free/dbip-country-lite-{jaar}-…` | Download address of the country database; {jaar} and {maand} are filled in (if that fails, the previous month). Must be a gz CSV in the DB-IP format. |
| `INZ_ASN` | on/off | `1` | Update the ASN database (network owner per IP, iptoasn.com) weekly. 0 = no longer download. Only works when INZ_GEO is on. |
| `INZ_ASN_URL` | url | `https://iptoasn.com/data/ip2asn-combined.tsv.gz` | Download address of the ASN database (gz TSV in the ip2asn format). |
| `INZ_SHODAN` | on/off | `1` | Exposure map: at most every 20 hours (or on a new WAN IP) ask Shodan InternetDB what the internet sees on your WAN IP. 0 = no longer ask; the previous result stays in use. |
| `INZ_SHODAN_URL` | url | `https://internetdb.shodan.io/{ip}` | Address for Inzicht's Shodan query; {ip} is replaced by your WAN IP. |
| `V3_RUN_JONG_S` | number (s) | `600` | If the AI run analysed less than this many seconds ago, the 10-minute task skips its own analysis (causes, judgements, conflicts, incidents). Always during the run itself. |
| `V3_RUN_BESCHERM_S` | number (s) | `3900` | This long the 10-minute task does not overwrite the judgements and reassessed conflicts of the last AI run (those used the raw facts and the AI). 3900 s = 65 min, until the next run. |
| `V3_CONTACT_DAGEN` | number (d) | `30` | How many days the destinations per device from the traffic measurements (IP, port, bytes) are kept after last seen. Basis for beacon, SMTP, scan and upload detection. |

## Threat intel and v4 detections: feeds, ARP, briefing, audit

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `FEED_H` | decimal (h) | `6` | How old a threat list (abuse.ch, Spamhaus DROP, ET) may be before the hourly analysis downloads it again; Inzicht uses the same files. 'Refresh now' always fetches immediately. *(empty = error at startup; invalid = error at startup)* |
| `SHODAN_H` | decimal (h) | `12` | Every how many hours the hourly analysis asks Shodan InternetDB again what the internet sees on your WAN IP ('Refresh now' is always possible). Inzicht asks that separately, at most every 20 hours (INZ_SHODAN). *(empty = error at startup; invalid = error at startup)* |
| `V4` | on/off | `1` | Main switch for the v4 steps of the 10-minute task: ARP, firmware, audit, domain checks, feeds, EPSS, briefing and the v4 detections (also those of switch/AP). 0 = all those steps drop out. |
| `V4_INTEL` | on/off | `1` | Synchronise threat feeds (KEV, abuse.ch, OpenPhish, Spamhaus, HIBP …) and look them up in the evidence model. 0 = download nothing more; the v4 detections and AI prompts still use what is already in intel.db. |
| `V4_FEED_*` | on/off | `1` | One threat feed on/off; 0 = no longer synchronise (what is already in intel.db keeps counting). * = KEV, EXPLOITDB, URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, DROP, ET, TOR, HIBP or SSLBL. |
| `V4_URL_*` | url | `<built-in URL of that feed>` | Another download URL for one feed, with the same format; empty = the built-in source. * = KEV, EXPLOITDB, URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, DROP, ET, TOR, HIBP or SSLBL (EPSS: see V4_URL_EPSS). |
| `V4_BEWAAR_*` | decimal (d) | `<THREATFOX 30, OPENPHISH 14, others 0>` | Days an IOC stays after it disappeared from the feed; 0 = replace everything at every sync. * = URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, ET, TOR or SSLBL (network blocks, such as DROP, are always replaced). |
| `V4_INTEL_FACTOR` | decimal | `1` | Multiplies the update interval of every feed (6 h to 7 d, fixed per feed): 2 = half as often, 0.5 = twice as often, 0 = every round. After a failed download a separate, shorter waiting time applies. |
| `V4_INTEL_MAX_S` | number (s) | `240` | Time budget for one synchronisation round of the feeds; what is still due after that moves to the next round of the 10-minute task. |
| `V4_INTEL_FEED_MAX_S` | number (s) | `180` | Maximum duration of the download of one feed; longer = aborted as an error (the previous data stays, a new attempt follows later). |
| `V4_INTEL_TIMEOUT` | number (s) | `90` | How long a feed server may stay silent during a download before it stops as an error (read timeout; connecting has a fixed 15 s). |
| `V4_INTEL_MAX_MB` | number (MB) | `60` | Maximum size of one feed download; larger = aborted as an error (previous data stays). Exploit-DB has its own limit of 90 MB; unpacked a feed may be 4× as large. |
| `V4_EPSS` | on/off | `1` | Fetch EPSS scores (probability of exploitation according to FIRST.org) for the CVEs the detections see (Shodan, pkg audit, CrowdSec), at most every hour, and when looking up a CVE. 0 = no EPSS. |
| `V4_URL_EPSS` | url | `https://api.first.org/data/v1/epss` | Another URL for the EPSS API; must give the same JSON answer to ?cve=…. Empty = FIRST.org. |
| `V4_EPSS_GRENS` | decimal | `0.3` | EPSS probability (0–1) from which a CVE counts as important (WAN CVEs from Shodan, vulnerable firewall packages), next to KEV and public exploit. Lower = more alerts. The adjustment can override this. |
| `V4_KEV_DAGEN` | number (d) | `30` | How many days back a new vulnerability on the CISA KEV list is reported when it affects a brand of network equipment in your network (TP-Link, Synology …). The adjustment can override this. |
| `V4_LEK_DAGEN` | number (d) | `120` | A data breach (HIBP) at a service your devices use counts if the breach or its announcement is at most this many days old; a breach at your own domain always. The adjustment can override this. |
| `V4_DNS_UUR` | number (h) | `24` | How many hours of DNS requests the v4 detections look back (phishing, C2, malware, brand phishing, visited lookalikes). Higher = further back. |
| `V4_SLOT_WACHT_S` | number (s) | `240` | Only with 'python -m v4.taak --detecties' (by hand, or the 'update sources' button without systemd): how long to wait for a running 10-minute task; after that the detections are skipped. |
| `V4_ARP` | on/off | `1` | Every round of the 10-minute task, read the ARP table and the ARP messages from the OPNsense system log (MAC changes, someone claiming the firewall IP). 0 = off: no new data for the ARP spoofing detection. |
| `V4_SYSLOG_RIJEN` | number (lines) | `400` | How many recent lines of the system log (search term 'arp') are fetched every round for the ARP kernel messages. |
| `V4_ARP_VENSTER_S` | number (s) | `7200` | A MAC change of an IP in the ARP table only counts if that IP was still seen with the old MAC address at most this many seconds earlier. |
| `V4_ARP_SAMEN_S` | number (s) | `3600` | MAC changes only count between two MAC addresses that switch back and forth within this time (both active at the same time); a new device on a reused DHCP address is then not spoofing. |
| `V4_ARP_FLAP` | number (changes) | `3` | Minimum number of MAC changes in 24 h for an ARP spoofing detection of an IP; a kernel message that someone uses the firewall IP always counts. The adjustment can override this. |
| `V4_ARP_MAX_IPS` | number (IPs) | `4` | A MAC address that is in the ARP table for this many IPv4 addresses or more at the same time is noted: its changes count as roaming (repeater/bridge) and it is extra evidence for spoofing of the firewall IP. |
| `V4_ARP_VIP` | list | `—` | IP addresses that deliberately switch between two MAC addresses (keepalived/CARP VIPs): their changes are never ARP spoofing (ext58). |
| `V4_ARP_VIP_AUTO` | on/off | `1` | Recognise an HA VIP automatically: all MACs of the same brand (OUI) and each also has its own address. Such a change is skipped instead of reported as spoofing. 0 = only V4_ARP_VIP (ext58). |
| `V4_SPOOF_MIN` | number (packets) | `5` | Minimum number of packets in 24 h that the firewall stopped with an antispoof or bogon rule, from a private source address on a LAN/VLAN, for an IP spoofing detection. The adjustment can override this. |
| `V4_FIRMWARE` | on/off | `1` | Every 12 h read the OPNsense firmware status (version, available updates, reboot needed) for the start page. 0 = off; then the nightly pkg audit does not run either. |
| `V4_AUDIT` | on/off | `1` | Every night (between 2:00 and 6:00) run 'pkg audit' on the firewall, like System › Firmware › Audit (changes nothing): detection of vulnerable packages. Only works when V4_FIRMWARE is on. |
| `V4_AUDIT_WACHT_S` | number (s) | `90` | How long to wait until pkg audit on the firewall is done (checked every 3 s); after that the audit counts as failed and a new attempt follows the next night. |
| `V4_DOMEINEN` | list | `<Domains>` | Your own domain(s), comma-separated, for the SPF/DMARC and lookalike check and data breaches; DNS to your own domain does not count as a threat. Empty = DOMEINEN. The anonymous export uses them too. |
| `V4_DOMEIN` | on/off | `1` | Daily check of SPF and DMARC of your own domain(s) via DNS over HTTPS (detection: e-mail in your name can be forged). 0 = off. |
| `V4_DOH_URL` | url | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS server with a JSON answer (application/dns-json, like Cloudflare) for the SPF/DMARC and lookalike check. Empty = Cloudflare. |
| `V4_LOOKALIKE` | on/off | `1` | Daily (between 1:00 and 7:00) check which typosquat variants of your own domain(s) really exist (A or MX record); new variants become a detection. 0 = off. |
| `V4_LOOKALIKE_MAX` | number (variants) | `220` | At most how many variants per own domain are checked (first other extension, homoglyph, omission …). Higher = more thorough, but more DNS questions and time. |
| `V4_LOOKALIKE_MAX_S` | number (s) | `240` | Time limit for the whole lookalike check; after it, it stops with an error and domains found earlier are not marked as gone. |
| `V4_AI` | on/off | `1` | Appends the facts from the threat feeds about the domains, IPs and CVEs in it to every AI prompt (summary and Gatekeeper also the open v4 detections). 0 = no threat block. Separate from V4 and V4_INTEL. |
| `V4_AI_MAX_TEKENS` | number (characters) | `900` | Maximum length of that threat block per prompt; facts that no longer fit are dropped. Below ± 300 only the header remains. |
| `V4_BRIEFING` | on/off | `1` | Daily threat briefing (max. 5 points) by the AI from the facts of the last 24 h, checked for invented CVEs, domains and IPs; on the start page and in Threat. 0 = off, also via the button. |
| `V4_BRIEFING_UUR` | number (hour of the day) | `7` | Earliest hour (local time) at which the daily briefing is made; if the hourly AI run is running, it moves one round. |
| `V4_BRIEFING_PREDICT` | number (tokens) | `900` | Maximum number of tokens the AI may write for the briefing (num_predict). Too low = cut-off answer and a failed attempt. |
| `V4_BRIEFING_MAX_S` | number (s) | `240` | Time limit for the AI answer of the briefing; after it the attempt counts as failed and the 10-minute task continues. |
| `V4_BRIEFING_OPNIEUW_S` | number (s) | `10800` | Waiting time after a failed briefing before a new attempt; at most 3 attempts per day. The 'briefing now' button bypasses this. |

## CrowdSec and CTI

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `CS_URL` | url | `—` | Address of the CrowdSec Local API (LAPI) on the firewall, e.g. http://192.168.1.1:8080. Without it (or if the LAPI fails) v1 and Inzicht read CrowdSec via the OPNsense API. |
| `CS_KEY` | text · secret | `—` | Bouncer key for the LAPI (cscli bouncers add aiverslag-ro): fetches the full blocklist and the decisions per external IP. Only works with CS_URL. |
| `CS_MACHINE` | text · secret | `—` | Machine ID (watcher) to log in to the LAPI: read alerts, ban via the Fix button and lift bans. Does not itself count in the heartbeat check of the agents. |
| `CS_PASSWORD` | text · secret | `—` | Password of the LAPI machine CS_MACHINE; without CS_URL, CS_MACHINE and CS_PASSWORD together no LAPI login. |
| `CS_ALIASES` | list | `crowdsec_blocklists,crowdsec6_blocklists` | OPNsense aliases (pf tables) with the CrowdSec blocklist: traffic is compared with them and their size is monitored. |
| `CS_WANT` | list | `crowdsecurity/opnsense,crowdsecurity/sshd,crowdsecurity/h…` | Recommended CrowdSec collections (hub names); if one is missing or disabled, an alert follows with the cscli command. (ext.py also reads this, with crowdsecurity/linux, without effect.) |
| `CS_STALE_MIN` | number (min) | `15` | After this many minutes without contact from the firewall bouncer (then new bans are not applied) or without a heartbeat from the CrowdSec agents, an alert follows. *(empty = error at startup; invalid = error at startup)* |
| `CS_BL_DROP` | decimal | `0.5` | Alert (high) when the CrowdSec blocklist drops below this fraction of its normal size (median of previous runs, from 100 addresses); 0.5 = below half. *(empty = error at startup; invalid = error at startup)* |
| `CS_BAN_DURATION` | text | `24h` | Duration of a CrowdSec ban set by the Fix button via the LAPI (Zenarmor threat or malicious according to CTI), also in the proposed cscli command. Notation such as 4h, 24h, 168h. |
| `CS_CTI_KEY` | text · secret | `—` | API key for CrowdSec CTI (reputation of external IPs). Without a key no new lookups; what is already in the cache stays in use. |
| `CTI_AUTO` | on/off | `1` | After every run the AI model itself chooses at most 2 suspicious external IPs for a CTI lookup, within the budget. Note: only the value 1 turns this on (not yes or true). *(only 1 = on)* |
| `CTI_MONTH_MAX` | number (per month) | `100` | Maximum number of CTI lookups per calendar month (free tier: 120); the gatekeeper spreads them over the month. *(empty = error at startup; invalid = error at startup)* |
| `CTI_DAY_MAX` | number (per day) | `6` | Maximum number of CTI lookups per day; priority high may add CTI_RESERVE. Note: ext7 reads the same key with default 30, but that lookup has been replaced and does not count. *(empty = error at startup; invalid = error at startup)* |
| `CTI_RESERVE` | number (per day) | `10` | Extra lookups per day on top of CTI_DAY_MAX, only for priority high (internal device involved); the monthly maximum still applies. *(empty = error at startup; invalid = error at startup)* |
| `CTI_RUN_MAX` | number (per run) | `3` | Maximum number of real CTI lookups per analysis run (automatic choice and hunt); the chat and the lookup button in the web page do not count. *(empty = error at startup; invalid = error at startup)* |
| `INZ_CS_VERIFY` | on/off | `0` | Verify the TLS certificate of the CrowdSec LAPI (CS_URL) (system CAs) when Inzicht fetches alerts and decisions. Only 1 turns verification on; any other value = no verification. *(only 1 = on)* |
| `V3_CROWDSEC` | on/off | `1` | Fetches CrowdSec alerts and active decisions (also bans of own devices): via the LAPI if CS_URL is set, otherwise or on error via the OPNsense API. 0 = do not fetch. |
| `V3_CS_MIN` | number (min) | `30` | Every how many minutes CrowdSec is read; rounded up to a multiple of 10 min. |

## Maltrail, Zenarmor, Proxmox, Zabbix, syslog, certificates

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `ABUSECH_KEY` | text · secret | `—` | abuse.ch Auth-Key (free via auth.abuse.ch) for URLhaus, ThreatFox, Feodo Tracker and SSLBL. Without a key URLhaus and ThreatFox are off and abuse.ch may refuse downloads. |
| `ZEN_TOKEN` | text · secret | `—` | Shared secret that the push script on the firewall (zenpush.py) sends as the header X-Token. Without ZEN_TOKEN the web service refuses every Zenarmor push. |
| `ZEN_AAN` | on/off | `1` | Zenarmor in use. 0 = the Zenarmor checks (service, push, extras) are skipped instead of reporting a failure because no push ever comes (ext61). |
| `ZEN_MAX_EVENTS` | number (per run) | `30000` | Maximum number of Zenarmor events (push and API) processed per run; higher = more complete but slower. *(empty = error at startup; invalid = error at startup)* |
| `ZEN_BAN_MIN` | number (events) | `5` | From this many Zenarmor threat events with the same external IP that CrowdSec does not block, an alert follows with a ban or block proposal (Fix button). *(empty = error at startup; invalid = error at startup)* |
| `MALTRAIL_URL` | url | `<host of OPN_URL, port from the plugin>` | Address of the Maltrail server, e.g. http://192.168.1.1:8338. Empty = host of OPN_URL with the port from the plugin configuration in OPNsense (8338 if missing). |
| `MALTRAIL_USER` | text · secret | `admin` | User name with which Inzicht logs in to the Maltrail server to read the events. |
| `MALTRAIL_PASSWORD` | text · secret | `—` | Password of that Maltrail user; only used when MALTRAIL_HASH is empty. Without both Inzicht reads the hash from OPNsense (API right Services: Maltrail). |
| `MALTRAIL_HASH` | text · secret | `<sha256 of MALTRAIL_PASSWORD, otherwise from OPNsense>` | SHA-256 hash of the Maltrail password, as in the Maltrail configuration. Empty = calculated from MALTRAIL_PASSWORD, otherwise read from the plugin configuration in OPNsense. |
| `PVE_URL` | url | `—` | Address of the Proxmox API, e.g. https://192.168.1.5:8006. With PVE_TOKEN, nodes, VMs, failed tasks and failed logins appear in the category Other services. |
| `PVE_TOKEN` | text · secret | `—` | Proxmox API token as user@realm!tokenname=secret, with read rights (Sys.Audit, Sys.Syslog, VM.Audit, Datastore.Audit). |
| `PVE_VERIFY` | text | `0` | TLS verification of the Proxmox API: 0 = none, 1 = system CAs, or the path to a CA file (e.g. a copy of /etc/pve/pve-root-ca.pem). A path that does not exist gives an error (1.8.4). |
| `ZBX_URL` | url | `—` | Address of the Zabbix API (…/zabbix/api_jsonrpc.php). With ZBX_TOKEN the open Zabbix problems (severity warning or higher) enter the analysis. |
| `ZBX_TOKEN` | text · secret | `—` | API token of a read-only Zabbix user; without a token Zabbix stays out of the analysis. |
| `ZBX_VERIFY` | text | `0` | TLS verification of the Zabbix API: 0 = none, 1 = system CAs, or the path to a CA file. A path that does not exist gives an error (1.8.4). |
| `SYSLOG_DIR` | path | `/var/log/remote` | Directory in which rsyslog writes a .log file per device; every run reads the new lines for errors and failed logins. No files = off. |
| `SYSLOG_MAX_BYTES` | number (B) | `20000000` | Read at most this many bytes per syslog file per run; if more was added, only the newest part is read. *(empty = error at startup; invalid = error at startup)* |
| `SYSLOG_NOISE` | regex | `systemd-resolved\|NetworkManager.*dhcp\|avahi\|cron\[\|CR…` | Regular expression (case-insensitive) for syslog lines that are ignored as noise. |
| `CERT_WARN_DAYS` | number (d) | `30` | Alert when a certificate or CA in OPNsense (System › Trust) expires within this many days; below 7 days = high. Expired certificates keep being reported for 30 days. *(empty = error at startup; invalid = error at startup)* |
| `CERT_UITGEVERS` | list | `Let's Encrypt,ZeroSSL,Google Trust Services,Sectigo,DigiC…` | Known certificate issuers (part of the name is enough). A new certificate for your domain (DOMEINEN, via Certificate Transparency) from another issuer = high. |
| `ZS_H` | decimal (h) | `6` | How many hours of Zenarmor summaries (the push from the firewall) the overview item and the AI tools zen, zen_top and zenarmor look at. Higher = longer period. *(empty = error at startup; invalid = error at startup)* |
| `DOMEINEN` | list | `—` | Your own domains: monitored for new certificates (CT), TLS, DNS records and expiry date; also for lookalikes and SPF/DMARC (when V4_DOMEINEN is empty) and anonymisation in the export. Note: the export has no default. |
| `DOMEIN_H` | decimal (h) | `12` | Every how many hours the domain monitoring requests everything again (DNS records, crt.sh, TLS per host, expiry date); in between it reports based on the last stored state. *(empty = error at startup; invalid = error at startup)* |
| `INZ_MT_VERIFY` | on/off | `0` | Verify the TLS certificate of the Maltrail server (system CAs) when Inzicht fetches the events. Only 1 turns verification on; any other value = no verification. *(only 1 = on)* |
| `V3_MALTRAIL` | on/off | `1` | Reads the alerts of the Maltrail server on the firewall (port 8338) for the patterns and the Blocked overview. 0 = off. Not installed: look again every 6 h; unreachable: every hour. |
| `V3_MALTRAIL_MIN` | number (min) | `10` | Every how many minutes Maltrail is read; rounded up to a multiple of 10 min. |
| `V3_MALTRAIL_F2B` | regex | `attacker\|reputation\|potential[^"]*(web scan\|directory …` | Recognises which Maltrail alerts put the source on BlocklistMaltrail until midnight (like the plugin's FAIL2BAN_REGEX); case does not matter. Adjust it if you changed that regex in Maltrail. |
| `V3_MALTRAIL_DAGEN` | number (d) | `30` | How many days Maltrail alerts (summarised per hour) are kept after last seen. |

## Notifications and reports: push, ntfy, Telegram, webhook

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `PUSH_LEVEL` | choice | `ramp` | Starting level of emergency alerts (push and app): disaster = only attack or infection, critical = also failure of CrowdSec/Zenarmor or the firewall itself, off = none. Applies until you save something in Notifications. Choices: ramp, kritiek, uit. |
| `MELD_MAX_DAG` | number (per day) | `1` | Gatekeeper: maximum emergency alerts per 24 hours; score 10 may exceed it by one. 0 = only score 10 if there was none yet. The adjustment (V5) can override this value. *(empty = error at startup; invalid = error at startup)* |
| `MELD_MIN_SCORE` | number | `8` | Gatekeeper: minimum score (0–10) the AI must give a candidate for an emergency alert. Lower = alert sooner. The adjustment (V5) can override this value. *(empty = error at startup; invalid = error at startup)* |
| `MELD_DEDUP_DAGEN` | decimal (d) | `7` | Gatekeeper: the same incident (same rule and device) gets no new emergency alert for this many days. The adjustment (V5) can override this value. *(empty = error at startup; invalid = error at startup)* |
| `MELD_HERBEKIJK_U` | decimal (h) | `12` | Gatekeeper: an item that was already assessed or filtered out only qualifies again after this many hours. The adjustment (V5) can override this value. *(empty = error at startup; invalid = error at startup)* |
| `MELD_STIL` | on/off | `0` | 1 = also alarm when LabSentry has not analysed for hours (at level critical, after PUSH_STALE_H). Only 1 counts, and only once: at the first start of the gatekeeper; after that via Notifications. *(only 1 = on)* |
| `PUSH_STALE_H` | decimal (h) | `4` | After this many hours without a successful analysis the web service sends 'LabSentry is no longer running' (level critical, rule 'silent' on). Starting value: applies until you save something in Notifications. *(empty = error at startup; invalid = error at startup)* |
| `PUSH_KEYFILE` | path · internal | `/opt/aiverslag/vapid_private.pem` | File with the secret VAPID key for browser push; created (permissions 600) if missing. The installer sets this when moving the data to AIV_DATA. |
| `PUSH_SUB` | text | `mailto:aiverslag@example.com` | Contact address (mailto: or https:) sent as VAPID 'sub' with every browser push to the push service. No subscription and no secret. |
| `PUSH_AI` | on/off | `1` | Does nothing since the gatekeeper (which decides itself with the AI). Formerly: the AI first checked whether an emergency alert was really needed. *(only 1 = on)* |
| `PUSH_MAX_DAY` | number (per day) | `6` | Does nothing since the gatekeeper: the daily maximum comes from MELD_MAX_DAG (which also fills the field in Notifications). Formerly: maximum emergency alerts per 24 hours. *(empty = error at startup; invalid = error at startup)* |
| `PUSH_BURST` | number (items) | `6` | Does nothing: the rule 'suddenly many new serious alerts' (from this many new high items in 2 hours) has been off since the gatekeeper and is always filtered out by it. *(empty = error at startup; invalid = error at startup)* |
| `NTFY_URL` | url · secret | `—` | Full ntfy URL with topic (e.g. https://ntfy.sh/your-topic): new alerts, daily and weekly report go there. Empty = no ntfy. The topic is the secret. An active alert policy takes over sending per source (ext59, V5_MB_OVERNAME). |
| `NTFY_TOKEN` | text · secret | `—` | Access token for a protected ntfy topic (sent as Bearer). Empty = without token. |
| `TG_TOKEN` | text · secret | `—` | Token of your Telegram bot; together with TG_CHAT new alerts, daily and weekly report go to Telegram. Empty = no Telegram. An active alert policy takes over sending per source (ext59, V5_MB_OVERNAME). |
| `TG_CHAT` | text · secret | `—` | Chat id the Telegram bot (TG_TOKEN) sends to. Both are needed. |
| `WEBHOOK_URL` | url · secret | `—` | Webhook (Discord, Slack, Home Assistant …) that gets new alerts, daily and weekly report as JSON (fields content, text, title, message). Empty = no webhook. An active alert policy takes over sending per source (ext59, V5_MB_OVERNAME). |
| `NOTIFY_MIN` | choice | `hoog` | Which new alerts go to ntfy, Telegram and webhook: hoog = only severity high, midden = also medium with action needed. This bypasses the gatekeeper. Other value = hoog. Choices: hoog, midden. |
| `NOTIFY_DAG` | on/off | `1` | Also send the daily report to ntfy, Telegram and webhook. Only 1 = on (empty = off too). The weekly report always goes along. *(only 1 = on)* |
| `DAGRAPPORT_UUR` | number (hour of the day) | `7` | From this hour the next analysis makes the daily report (AI summary of the last 24 hours), once a day. Via the web interface it is always possible right away too. *(empty = error at startup; invalid = error at startup)* |
| `WEEK_UUR` | number (hour of the day) | `8` | On Monday from this hour the next analysis writes the weekly report (AI) and sends it to ntfy, Telegram or webhook if they are set. *(empty = error at startup; invalid = error at startup)* |

## Web service and security

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `WEB_URL` | url | `—` | Address of your LabSentry, e.g. https://report.example.org: link in the alerts (ntfy, Telegram, webhook). The host name passes the host check and counts as own domain in an anonymised export. |
| `PUBLIEK_URL` | url | `—` | Alternative to WEB_URL without a link in alerts: the host name is allowed by the host check and counts as own domain in an anonymised export. |
| `AIV_URL` | url | `—` | Same as PUBLIEK_URL: the host name is allowed by the host check and counts as own domain in an anonymised export. |
| `WEB_HOSTS` | list | `—` | Extra host names for the web service; *.domain is allowed, * = no host check. localhost, the own host name, nginx names, WEB_URL and IP addresses are always allowed; another name gets 421. |
| `WEB_USER` | text · secret | `—` | User name for an HTTP login (Basic) on the whole web service, only together with WEB_PASS. Service worker, manifest, alert buttons, paired app and Zenarmor push keep working. |
| `WEB_PASS` | text · secret | `—` | Password for WEB_USER; empty = no login. |
| `WEB_LOGIN_MAX_FOUT` | number | `10` | After this many failed logins within 5 minutes that address gets 429 until it slows down (minimum 3; 1.8.4). |
| `WEB_CSRF_KOP` | on/off | `1` | Requires the header X-Requested-With: aiverslag on every write action (protection against CSRF without login). 0 = do not require; the same-origin check stays. |
| `WEB_CSP` | text | `<built-in CSP>` | Own Content-Security-Policy for all answers of the web service. Empty = the built-in strict policy (only the classic interface may use inline scripts), 0 = no CSP header. |
| `WEB_WAN` | choice | `lezen` | What a visitor from outside (Cloudflare, a public address or through an undeclared proxy) may do. lezen = read, write only with the app · app = everything only with the app · open = everything. Default lezen with a web login, app without (1.8.4). Choices: lezen, app, open. |
| `WEB_LAN_NETTEN` | list | `—` | Extra networks (CIDR) that count as your own network for WEB_WAN, e.g. a public IPv6 prefix of your LAN. Private addresses, 100.64.0.0/10 (VPN) and the server itself always count as own network. |
| `WEB_WAN_IPS` | list | `—` | Addresses or networks (CIDR) that always count as outside for WEB_WAN, e.g. a proxy on the LAN that passes public traffic without a Cloudflare header. |
| `WEB_AUTHENTIK` | on/off | `1` | From outside also in after Authentik: the header of WEB_AUTHENTIK_KOP counts as access (like the app), but only from an address in WEB_PROXY_IPS and not on paths NPM lets through without Authentik or together with an app key. 0 = off (ext61). |
| `WEB_AUTHENTIK_KOP` | text | `X-authentik-username` | The header in which NPM (forward auth) passes the Authentik user (ext61). |
| `WEB_AUTHENTIK_GEHEIM` | text · secret | `—` | Long random value the proxy sends only after the Authentik check (header WEB_AUTHENTIK_GEHEIM_KOP). Set = the Authentik header only counts with this secret. See docs/reverse-proxy.md (1.8.4). |
| `WEB_AUTHENTIK_GEHEIM_KOP` | text | `X-Aiverslag-Proxy-Secret` | The header in which the proxy sends WEB_AUTHENTIK_GEHEIM (1.8.4). |
| `WEB_PROXY_IPS` | list | `—` | Addresses of your reverse proxies (NPM, Traefik), not a whole network. Their X-Forwarded-For counts as the visitor's address and their Authentik header is trusted. Other forwarded traffic, or without the visitor's address, counts as outside. |
| `WEB_SCHRIJFLOG` | on/off | `1` | Logs every write action (POST, PUT, DELETE …) with source IP, origin and user agent in the write log (verslag2.db). 0 = do not log. |
| `GUI` | choice | `v2` | Which interface is on /: v2 (the new one, default) or klassiek (the previous one). The other stays reachable on /v2 or /klassiek. The switch at the top right (⇄ V1 / ⇄ GUI V2) remembers a choice per browser that takes precedence. Choices: v2, klassiek. |
| `SSE_INTERVAL_S` | decimal (s) | `2` | How often the live stream of the web interface (/api/events) looks for changes; limited to 0.5–30, an invalid value = 2. |
| `V4_START_CACHE_S` | number (s) | `20` | How long the web service keeps the data of the start page (SOC dashboard, also the threat level for the app) in memory. 0 = recalculate every time. |

## Android app and pairing

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `APP_ORIGINS` | list | `—` | Origins (e.g. capacitor://localhost) that get CORS with credentials on the web service. Empty = no CORS (default since ext40; the Android app does not need it). |
| `CA_FILE` | path | `/etc/ssl/aiverslag/ca.crt` | Your own CA certificate (from https_setup.sh); the app API and the App panel show its SHA-256 fingerprint, so you can check it when pairing. |
| `APP_TOKEN_DAGEN` | decimal (d) | `90` | A paired app that has not talked to the web service for this many days loses its token and must pair again (ext49). Since ext48 that token is the only write right from outside. 0 = never expire. |
| `APK_DIR` | path | `/opt/aiverslag/app` | Directory with the built Android app (aiverslag.apk and apk.json): the web service offers them on /aiverslag.apk and the installer builds the new APK here. |
| `V5_APP_SSE_S` | number (s) | `2` | How often the light event stream of the Android app checks for new alarms. Limited to 1–10 s; only read again after a restart of the web service. |
| `V5_APP_PING_S` | number (s) | `20` | Heartbeat on the app's open connection when nothing happens; each time it is also checked whether the app token is still valid. The app counts on 20 s. Limited to 1–60 s; after a restart of the web service. |
| `V5_APP_NIVEAU_S` | number (s) | `60` | How often the app's stream recalculates the threat level; only a change is sent. Minimum 10 s. |

## Export and adjustment (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_EXPORT_MAP` | path | `<AIV_DATA>/export` | Directory for the export packages (zip), the anonymisation key export.map and the 'no secret' exceptions (permissions 0700). Downloading only works from this directory. |
| `V5_EXPORT_DAGEN_MAX` | number (d) | `30` | Longest period you can choose for one export (1 to this value); the GUI offers 7, 14 and 30 days as far as they fall below it. |
| `V5_EXPORT_PROMPTS` | number (prompts) | `50` | Default number of full AI calls (prompt and answer from the prompt log sample, spread over the roles) in an export package; per export you choose 0–1000. |
| `V5_EXPORT_MAX_MB` | decimal (MB) | `20` | Maximum size of an export package (zip). Too large = shortened automatically (fewer lines and prompts, up to 4 attempts), otherwise the export fails. Greater than 0; invalid or 0 = 20. |
| `V5_EXPORT_BEWAAR` | number (packets) | `10` | How many export packages the worker's daily maintenance keeps (the newest); older than 30 days goes away anyway. 0 = all gone. |
| `V5_EXPORT_ALLEEN_LAN` | on/off | `0` | 1 = download export packages only from a private address in your own network (via the Cloudflare tunnel the real source IP counts; localhost/proxy is refused). Since ext47 yes/on/true work too. |
| `V5_IMPORT_MAX_KB` | number (KB) | `1024` | Maximum size of an imported adjustment file (bijsturing.json); larger is refused. |
| `V5_FRAGMENT_MAX_TEKENS` | number (characters) | `600` | Maximum length of a prompt fragment per AI role from the adjustment: longer is refused on import and cut off when used. |
| `V5_PROMPTLOG` | on/off | `1` | AI call log in werk.db: per Ollama call role, model, tokens, duration and error, plus a sample with the full text (for the export among others). 0 = log nothing; the AI call itself works normally. |
| `V5_PROMPTLOG_KANS` | decimal | `0.2` | Probability (0–1) that a successful AI call is kept with full prompt and answer; errors and cut-off answers always. 0 = only those. |
| `V5_PROMPTLOG_MAX_DAG_ROL` | number (per role per day) | `30` | At most how many AI calls per role per day are kept via the sample with full text (errors and cut-off answers always). |
| `V5_PROMPTLOG_MAX_TEKENS` | number (characters) | `20000` | Prompt and answer are each shortened to this many characters in the prompt log. |
| `V5_PROMPTLOG_DAGEN` | number (d) | `30` | How many days the AI call log (prompt log in werk.db) is kept; older is erased in the worker's daily maintenance. 0 = do not clean up. |

## AI analyst, sources and enrichment (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_ANALIST` | on/off | `1` | Main switch of the AI analyst. 0 = no more runs: not via the button, not automatically, no follow-up after a recording, and (since ext47) no task that was already queued either. |
| `V5_ANALIST_AUTO` | on/off | `1` | Let the worker start runs itself for open incidents with priority from V5_ANALIST_PRIO, within the hourly budget (V5_ANALIST_PER_UUR, V5_ANALIST_UUR_S). 0 = only runs via the button, rechecks and follow-up. |
| `V5_ANALIST_PRIO` | decimal | `6.0` | From which incident priority (scale 0-10) the analyst starts automatically. Lower = more incidents analysed. Also adjustable via adjustment (2-8); that value then takes precedence. |
| `V5_ANALIST_HERHAAL_U` | number (h) | `12` | An incident is only analysed automatically again if its last run (done, busy or waiting) is older than this number of hours. |
| `V5_ANALIST_PER_UUR` | number (per hour) | `3` | Maximum number of automatic runs per hour. 0 = no automatic runs. Runs via the button do not count here. |
| `V5_ANALIST_UUR_S` | number (s) | `900` | Hourly budget of AI compute time: if all analyst runs of the last hour together used this many seconds of AI, no more automatic run starts. Runs via the button are not stopped. |
| `V5_ANALIST_MAX_S` | number (s) | `300` | Time budget per run, limited between 30 and 330 s. After 75 % evidence collection stops; the rest is kept for the final story. |
| `V5_ANALIST_MAX_TOKENS` | number (tokens) | `24000` | Token budget per run (question + answer of all AI calls together), at least 2000. After 75 % collection stops; if it is used up entirely, there is no final story. |
| `V5_ANALIST_MAX_API` | number (calls) | `40` | Maximum number of OPNsense API calls per run (live tools such as states, insight, vpn, pcap), at least 1. After 75 % collection stops; tools that would exceed it are refused. |
| `V5_ANALIST_STAPPEN` | number (steps) | `6` | How many times the AI may choose tools itself per run, after the mandatory checks of the playbook. Limited between 0 and 12; 0 = only the playbook checks. |
| `V5_ANALIST_MODEL_KLEIN` | text | `<MODEL_KLEIN, else MODEL, else qwen3.5:9b>` | Ollama model for the hypotheses and the choice of tools. Empty = MODEL_KLEIN, otherwise MODEL, otherwise qwen3.5:9b. |
| `V5_ANALIST_MODEL` | text | `<INV_MODEL, otherwise MODEL, otherwise the small analyst …` | Ollama model for the final story (claims with evidence and the summary). Empty = INV_MODEL, otherwise MODEL, otherwise the small analyst model. |
| `V5_ANALIST_CTX` | number (tokens) | `12288` | Context window (num_ctx) Ollama gets with every AI call of the analyst. Larger = more text fits in, but it needs more GPU memory. |
| `V5_ANALIST_PREDICT_KLEIN` | number (tokens) | `700` | Maximum length of the AI answer (num_predict) when drafting the hypotheses. Too low = the answer is cut off and the run continues without hypotheses. |
| `V5_ANALIST_PREDICT_STAP` | number (tokens) | `400` | Maximum length of the AI answer for each choice of the next tool (400 since ext52, with the explanation at most 240 characters). Too low = the answer is cut off and the AI steps stop. |
| `V5_ANALIST_DUBBEL_MAX` | number (times) | `2` | If the AI picks a step already done in this run this many times in a row, the AI steps stop and the story follows. After the first repeat it is told what was already done. At least 1. |
| `V5_ANALIST_PREDICT_GROOT` | number (tokens) | `1200` | Maximum length of the final story (large model). Too low = the answer is cut off and the run ends without a story. |
| `V5_ANALIST_TOOLS` | list | `—` | Allowlist of tools, comma-separated (e.g. incident,contact,intel), names exactly as in AI analyst › Tool use. Empty = all tools. Also applies to the mandatory checks of the playbook. |
| `V5_ANALIST_TOOLS_UIT` | list | `—` | Tools the analyst may not use, comma-separated (e.g. pcap,banner). Empty = nothing disabled. Takes precedence over V5_ANALIST_TOOLS. |
| `V5_ANALIST_BEWAAR_D` | number (d) | `90` | Analyst runs (with their steps and claims) older than this number of days are deleted during daily maintenance. |
| `V5_BRONNEN` | on/off | `1` | Periodic check of the analyst's OPNsense sources (Insight, Unbound, VPN, pf, ACME …): does every source work, or is a permission or plugin missing. 0 = not automatic; the 'Test all sources now' button still works. |
| `V5_BRONNEN_INTERVAL_U` | number (h) | `6` | How many hours between automatic runs of that source check; at least 1 (a smaller value counts as 1). |
| `V5_EXFIL_MB` | number (MB) | `200` | Tool 'insight': only exfiltration evidence if an own device sent at least this many MB to one public destination within the window (default 24 h), not a CDN or large network. Separate from V3_EXFIL_MB. |
| `V5_RDNS` | on/off | `1` | Reverse DNS (PTR lookup) for the 'rdns' tool, with cache (24 h found, 6 h not found). 0 = no lookup; the tool then reports that there is no PTR record. |
| `V5_RDNS_POORT` | number | `—` | Port of your own DNS server (OWN_DNS) for those PTR lookups; only used if OWN_DNS is set. Empty = port 53. Not a valid number = no PTR (6 h in the cache). |
| `V5_BANNERS` | on/off | `1` | Tool 'banner': the analyst reads the first bytes, the HTTP Server header or the TLS certificate of a service, only on your own network and your own WAN address. 0 = off. |
| `V5_ACTIEF_EXTERN` | on/off | `0` | 1 = the 'banner' tool may also contact a public address outside your own WAN. Off by default: contacting a suspicious host is no longer a passive action. |
| `V5_ABUSEIPDB_KEY` | text · secret | `—` | AbuseIPDB API key. Set = the risk score ('risico' tool) also queries AbuseIPDB: up to +40 points, cache 24 h, daily budget V5_RISICO_BUDGET_DAG. Empty = no AbuseIPDB. |
| `V5_ABUSEIPDB_URL` | url · internal | `https://api.abuseipdb.com/api/v2/check` | Address of the AbuseIPDB API for the risk score. Only needed to point to another server; the tests put a fake server here. |
| `V5_GREYNOISE` | on/off | `0` | 1 = the risk score also queries GreyNoise (community API): benign -20, malicious +20, scanner +5 points. Cache 24 h, daily budget V5_RISICO_BUDGET_DAG; a key is optional. |
| `V5_GREYNOISE_KEY` | text · secret | `—` | Optional API key for GreyNoise, sent with every lookup. Empty = without a key. Only has effect with V5_GREYNOISE=1. |
| `V5_GREYNOISE_URL` | url · internal | `https://api.greynoise.io/v3/community/` | Address of the GreyNoise API; the IP address is appended directly (so end with /). Only needed to point to another server; the tests put a fake server here. |
| `V5_RISICO_BUDGET_DAG` | number (per day) | `50` | Maximum number of real lookups per day, separately for AbuseIPDB and GreyNoise (answers from the cache don't count). When used up, the risk score skips that source; 0 = never look up. |
| `V5_BEWIJS_EXTRA` | on/off | `1` | External evidence (new observations by the analyst, packet capture and the inspector) counts in the evidence model for judgements and incidents. 0 = it is still stored but does not count. |
| `V5_BEWIJS_EXTRA_BLOKKADE` | on/off | `0` | 1 = that external evidence also counts in the block advice about blocked devices. Off by default: the AI may never block indirectly. Only works with V5_BEWIJS_EXTRA on. |
| `V5_BEWIJS_GELDIG_U` | number (h) | `72` | How long a new piece of external evidence counts, from the observation. After that it expires, unless the same observation is made again. |

## Packet capture (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_PCAP` | on/off | `1` | Main switch for packet capture. 0 = off, same as PCAP_APPROVAL_MODE=disabled: every request (including yours) is refused. |
| `PCAP_APPROVAL_MODE` | choice | `confirm` | Who approves captures requested by the analyst: confirm = you (without a decision it expires), auto = run immediately within the limits, disabled = refuse everything. Unknown value = confirm. Choices: auto, confirm, disabled. |
| `V5_PCAP_MAX_S` | number (s) | `30` | Maximum duration of one capture, limited between 5 and 30 s. OPNsense itself has no duration: LabSentry stops the capture after this time (or earlier when the maximum number of packets is reached). |
| `V5_PCAP_MAX_MB` | decimal (MB) | `2` | Maximum size of one capture, limited between 0.25 and 2 MB; together with V5_PCAP_SNAPLEN this determines the number of packets. Use a dot (0.5); an invalid value = 2. |
| `V5_PCAP_SNAPLEN` | number (B) | `1600` | How many bytes per packet are kept (snaplen), limited between 128 and 9216. Higher = more content per packet, but fewer packets within V5_PCAP_MAX_MB. |
| `V5_PCAP_PER_UUR` | number (per hour) | `6` | Maximum number of captures per hour (requests of the last hour, excluding refused and expired ones). Above that a new request is refused, including yours. |
| `V5_PCAP_MAX_OPEN` | number (requests) | `5` | Maximum number of requests open at the same time (waiting for approval or execution). Above that a new request is refused until the previous one is decided. |
| `V5_PCAP_GOEDKEUR_MIN` | number (min) | `30` | How long a request in confirm mode waits for your decision. Without a decision within this time it expires. |
| `V5_PCAP_INTERFACE` | text | `—` | Fixed interface for every capture (device name in OPNsense, e.g. igc1). Empty = automatic: the one of the subnet of the address or device involved, otherwise the WAN interface. Invalid name = every request fails. |
| `V5_PCAP_PROMISC` | on/off | `0` | 1 = the interface goes into promiscuous mode during the capture (also frames not addressed to the firewall). Off by default, also better alongside Zenarmor's netmap mode. |
| `V5_PCAP_SLEUTEL` | choice | `schrijven` | Which OPNsense API key the capture uses: write = OPN_KEY_RW (otherwise OPN_KEY), read = OPN_KEY, firmware = OPN_KEY_FW (otherwise OPN_KEY). That user needs the Diagnostics: Packet Capture privilege. Choices: schrijven, lezen, firmware. |
| `V5_PCAP_BEWAAR_D` | number (d) | `7` | After how many days the capture files (.pcap) are deleted during daily maintenance. The data about the request itself is kept for 90 days. |

## Inspector (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_INSPECTEUR` | on/off | `1` | Main switch of the inspector (read-only SSH check of your hosts). 0 = no connection to any host at all: no inspections (button, scheduler, playbook, AI analyst), no connection test, no pairing. |
| `V5_INSPECTEUR_DAGELIJKS` | on/off | `1` | Every paired host not inspected for more than 20 h automatically gets an inspection; this keeps the baseline fresh. 0 = only inspections on request or for an incident. |
| `V5_INSPECTEUR_AUTO` | on/off | `1` | Automatically starts an inspection when an open incident with prio ≥ V5_INSPECTEUR_PRIO concerns the IP of a paired host (at most one per 6 h per host). 0 = not for incidents. |
| `V5_INSPECTEUR_PRIO` | decimal | `7.0` | From which incident prio (0–10) the automatic inspection starts. Higher = only for the most serious incidents, lower = more often. |
| `V5_INSPECTEUR_PER_UUR` | number (per round) | `4` | How many automatic inspections the scheduler starts at most in one round. Despite the name, the code counts per worker round (every ± 5 min), not per hour; per host it stays at one per 6 h. |
| `V5_INSPECTEUR_CONNECT_S` | number (s) | `5` | How long SSH waits for the connection to the host before giving up. Limited to 2–10 s; each command also has a fixed timeout of 20 s. |
| `V5_INSPECTEUR_PARALLEL` | number | `4` | How many commands of one inspection run at the same time, each over its own SSH connection. Limited to 1–8; lower = less load on the host, but slower. |
| `V5_INSPECTEUR_MAX_S` | number (s) | `55` | Total waiting time for all commands of one inspection together; whatever is not finished by then counts as failed. Limited to 25–120 s. |
| `V5_INSPECTEUR_UITVOER_KB` | number (KB) | `64` | How much of the output per command is kept in the inspection log; the analysis always uses everything. 0 = keep nothing. Above 256 no effect: the output is already limited to 256 KB. |
| `V5_INSPECTEUR_UITVOER_D` | number (d) | `30` | After this many days daily maintenance deletes the stored command output from the inspection log. The log lines themselves (command, result, sha256) are kept longer. |
| `V5_INSPECTEUR_LOG_D` | number (d) | `365` | After this many days the inspection log lines are deleted. Note: maintenance of the work database deletes them after 180 days anyway, so above 180 this has no effect. |

## Switch and AP (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_NETWERK` | on/off | `1` | Main switch for switch and AP. 0 = no reads, no network detections, no place in the device map, no cable test and no blocking in Omada. Only does something if V5_SWITCHES or V5_OMADA_URL is filled in. |
| `V5_SWITCH_INTERVAL_S` | number (s) | `<V5_NETWERK_INTERVAL_S or 300>` | Time between two reads of the switches and the Omada controller, at least 60 s. Takes precedence over V5_NETWERK_INTERVAL_S. The worker runs every 5 min, so lower than 300 helps little. |
| `V5_NETWERK_INTERVAL_S` | number (s) | `300` | Second name for the read interval of switches and controller (at least 60 s); only applies if V5_SWITCH_INTERVAL_S is empty. |
| `V5_NETWERK_DETECTIES` | on/off | `1` | Detections from the physical layer for the evidence model (port without link, PoE, rogue AP, VLAN mismatch, loop …), after every read and in the 10-minute task. 0 = read, but no detections. |
| `V5_NETWERK_METING_D` | number (d) | `14` | How many days the measurements per switch port (link, errors, PoE) are kept, for the detections, the 24-hour counters and the port detail. 0 = don't clean up. |
| `V5_SWITCHES` | list | `—` | Your Easy Smart switches as name@ip or name@ip:port, separated by commas (max. 8). Only private IP addresses, no host names, and never a password in here. Empty = don't read switches. |
| `V5_SWITCH_USER` | text | `admin` | User name the report uses to log in to the web interface of the switches; the same for all switches. |
| `V5_SWITCH_PASS` | text · secret | `—` | Password of the switches (sent in plain HTTP over the LAN). Without a password a switch is not read; after a refused login reading stops until the password changes or you choose 'retry'. |
| `V5_SWITCH_PASS_*` | text · secret | `<V5_SWITCH_PASS>` | Password for one switch; takes precedence over V5_SWITCH_PASS. After PASS_ comes the switch name in capitals, with every character outside A-Z and 0-9 as _, e.g. V5_SWITCH_PASS_TL_SG1016PE. |
| `V5_SWITCH_TIMEOUT_S` | decimal (s) | `8.0` | How long to wait for one answer from a switch (connect or read) before the read fails as unreachable. |
| `V5_SWITCH_MAX_S` | decimal (s) | `45.0` | Total time for one read of one switch (log in, all pages, log out); after that it aborts. Never shorter than V5_SWITCH_TIMEOUT_S. Also applies to the cable test. |
| `V5_SWITCH_KABELTEST` | on/off | `1` | Allows a cable test on a switch port from the panel: the only action that does more than read (the link drops briefly). Never during a pause. 0 = off. |
| `V5_NET_FOUT_DREMPEL` | number (packets) | `20` | This many new bad packets on a port since the previous read give one 'errors' event in the network log. The port colour in the panel always uses 20. |
| `V5_NET_FOUT_UUR` | number (per hour) | `50` | Detection 'bad packets': this many bad packets (in + out) on one port in the last hour. Higher = less sensitive. |
| `V5_NET_FLAP_N` | number (per hour) | `3` | Detection 'flapping': this many times link down or up on one port in the last hour. Only changes between two reads count; quick changes in between are not seen. |
| `V5_NET_POE_BUDGET_PCT` | decimal (%) | `85` | From which share of a switch's PoE budget an event and a detection appear. The bar in the panel always uses 85 %. |
| `V5_NET_LUS_PPS` | decimal (packets/s) | `20000` | Detection 'possible loop or broadcast storm': at least two ports receive this many packets per second at the same time, averaged between the last two reads. Higher = less sensitive. |
| `V5_OMADA_URL` | url | `—` | Address of the Omada controller, e.g. https://<docker-host>:8043 (https only; only host and port count). Also requires client id and secret. Empty = don't read APs and clients. |
| `V5_OMADA_CLIENT_ID` | text · secret | `—` | Client id of the Open API app in Omada (Client mode, preferably a role with read-only rights). Needed together with the secret as soon as V5_OMADA_URL is filled in. |
| `V5_OMADA_CLIENT_SECRET` | text · secret | `—` | Secret of that Open API app. Only sent after the certificate check (pin, first contact or V5_OMADA_CA). |
| `V5_OMADA_ID` | text | `—` | The omadacId of your controller. Empty = requested automatically from the controller; fill it in if that fails (found with the app in Open API). |
| `V5_OMADA_SITE` | text | `—` | Which Omada site is read: name or siteId, case-insensitive. Empty or not found = the first site the controller returns. |
| `V5_OMADA_PIN` | text | `—` | Fixed SHA-256 fingerprint of the controller certificate (64 hex characters, with or without colons); takes precedence over the stored pin. Invalid = don't connect. Empty = pin from the panel or from the first contact. |
| `V5_OMADA_TOFU` | on/off | `1` | Without a pin, remember the certificate of the first contact and enforce it afterwards. 0 = first confirm the fingerprint yourself in Network › Omada before the secret is sent. |
| `V5_OMADA_CA` | path | `—` | Path to a CA file (PEM) for a regular certificate check, including the host name from V5_OMADA_URL. With V5_OMADA_PIN as well, the pin also applies (since ext47). Empty = pinning only. |
| `V5_OMADA_TIMEOUT_S` | decimal (s) | `10.0` | How long to wait for one answer from the Omada controller (per connection or read action). |
| `V5_OMADA_MAX_S` | decimal (s) | `90.0` | Total time for one read of the controller (all API calls together); after that it aborts. Never shorter than V5_OMADA_TIMEOUT_S. Blocking has a fixed limit of 60 s. |
| `V5_OMADA_SCHRIJF` | on/off | `0` | Allows you to block or unblock a client in Omada from the panel, with a confirmation text and a line in the decision log; the AI never does this. 0 = read only. |
| `V5_OMADA_SCHRIJF_CLIENT_ID` | text · secret | `—` | Client id of a separate Open API app with write permission, only used for blocking. Only works together with its secret; otherwise the report blocks via the read app. |
| `V5_OMADA_SCHRIJF_CLIENT_SECRET` | text · secret | `—` | Secret of that separate write app (together with V5_OMADA_SCHRIJF_CLIENT_ID). This keeps the token of every ordinary read read-only. |

## Uptime: monitors, availability and alerts

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_BEWAKING` | on/off | `1` | Main switch of monitoring (panel 🟢 Monitoring): ping, TCP, HTTP, DNS and TLS monitors, availability and notifications on down and up. 0 = no more checks; the data is kept. |
| `V5_BEWAKING_AUTO` | on/off | `1` | Automatic monitors for what the report already knows: firewall (ping, web, certificate, DNS), internet, switches, Omada and its APs, Proxmox, the inspector's hosts and Ollama. 0 = only your own monitors (the automatic ones disappear). |
| `V5_BEWAKING_INTERVAL_S` | number (s) | `300` | Time between two checks of a monitor, at least 60 s; a monitor can have a longer interval of its own. The worker runs every 5 min, so lower than 300 helps little. |
| `V5_BEWAKING_TIMEOUT_S` | decimal (s) | `3.0` | How long one check waits for an answer (HTTP and TLS double), 0.5 to 30 s. Longer = fewer false 'down' over wifi, but a round takes longer. |
| `V5_BEWAKING_PARALLEL` | number | `16` | This many checks at the same time (1 to 32). It is all network waiting, no GPU or much CPU. |
| `V5_BEWAKING_NEER_N` | number (checks) | `2` | A monitor is only 'down' after this many failed checks in a row (1 to 10): one lost ping gives no notification. |
| `V5_BEWAKING_SLA` | decimal (%) | `99.5` | Target for availability in the report (percent); a monitor below it is shown in red. Maintenance and 'unreachable behind the parent' don't count. |
| `V5_BEWAKING_MELD` | on/off | `1` | Monitoring notifications (down, back up, reminder) to ntfy, Telegram and webhook, bundled per round. 0 = only in the panel and as a detection. With an active notification policy for this source, ext59 takes over sending (V5_MB_OVERNAME). |
| `V5_BEWAKING_MELD_UUR` | number (per hour) | `6` | At most this many monitoring messages per hour; above that it stays in the panel. |
| `V5_BEWAKING_HERINNER_MIN` | number (min) | `60` | If a monitor is down this long, one reminder follows. 0 = no reminder. |
| `V5_BEWAKING_LANG_U` | number (h) | `24` | If a monitor is down longer, it is no longer news: the notification closes silently and the monitor appears under 'Down for a long time' (test again or take out of service). 0 = off (ext63). |
| `V5_BEWAKING_METING_D` | number (d) | `14` | How many days each individual measurement is kept (for the graph per monitor). The hourly summary for availability is kept 400 days. 0 = don't clean up. |
| `V5_BEWAKING_MAX` | number | `100` | Maximum number of automatic monitors; your own monitors may add another 40 on top. |
| `V5_BEWAKING_INTERNET` | list | `1.1.1.1` | Public addresses pinged as 'Internet' (max. 3, comma-separated), with the firewall as parent. Empty = no internet monitor. |
| `V5_BEWAKING_DNS_NAAM` | text | `one.one.one.one` | The name the automatic DNS monitor asks the firewall for (tests the resolver and the connection to the outside). |
| `V5_BEWAKING_DETECTIES` | on/off | `1` | Detections from monitoring for the evidence model (monitor down, slow, certificate expiring, flapping). 0 = monitor, but no detections. |
| `V5_BEWAKING_FLAP_N` | number (times) | `3` | From this many times 'down' within 6 hours the detection 'keeps dropping out' follows (at least 2). |
| `V5_BEWAKING_PING_N` | number (echoes) | `3` | This many echoes per ping check (1 to 10), 100 ms apart: packet loss and jitter are derived from them. 1 = one echo as in ext53 (no loss or jitter). |
| `V5_BEWAKING_VERLIES_PCT` | number (%) | `0` | General limit for packet loss of a ping monitor, over the last 4 rounds together; above it the monitor shows 'warning'. A monitor can have its own limit. 0 = off. |
| `V5_BEWAKING_JITTER_MS` | number (ms) | `0` | General limit for jitter (average difference between consecutive response times) of a ping monitor, over the last 4 rounds; above it 'warning'. A monitor can have its own limit. 0 = off. |
| `V5_BEWAKING_SAMEN_S` | number (s) | `120` | Monitors that go down within this many seconds of each other belong to one outage (host, VLAN, power) and become one notification. 0 = off (ext63). |
| `V5_BEWAKING_SAMEN_N` | number | `3` | From this many monitors down at the same time: one notification 'n devices down at the same time' instead of one per device (ext63). |

## Performance: CPU, memory, disk and ports of your devices, SNMP and thresholds

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_PRESTATIES` | on/off | `1` | Main switch of performance (panel 📈 Performance): cpu, memory, disk and traffic per port of this server, the firewall, Proxmox, the APs and your SNMP devices, with thresholds. 0 = read nothing anymore; the data is kept. |
| `V5_PRESTATIES_INTERVAL_S` | number (s) | `300` | Time between two rounds (300 to 3600 s). The worker runs every 5 min, so shorter is not possible; the rates (bit/s, errors per minute) use the real time between two reads. |
| `V5_PRESTATIES_PARALLEL` | number | `8` | Read this many devices at the same time (1 to 16). It is all network waiting, no GPU. |
| `V5_PRESTATIES_TOESTEL_S` | number (s) | `30` | Hard limit for reading one device (5 to 120 s); whatever is there by then counts (incomplete), the rest follows next round. |
| `V5_PRESTATIES_LOKAAL_CPU_N` | decimal | `0` | Number of CPUs of this server for the CPU % of 'This server' (the cpulimit of a Proxmox container is not visible from inside); only counts if lower than the assigned cores or cpu.max. 0 = automatic. |
| `V5_PRESTATIES_CPU_PCT` | number (%) | `90` | General threshold for a device's cpu; a device can have its own threshold (panel › Devices › Thresholds). Not for this server while the AI run is going. 0 = off. |
| `V5_PRESTATIES_MEM_PCT` | number (%) | `95` | General threshold for memory; only where cache and ZFS ARC can be excluded (not for Proxmox and the APs). 0 = off. |
| `V5_PRESTATIES_SCHIJF_PCT` | number (%) | `90` | General threshold for the usage of a data volume (no /boot, /run, tmpfs …). 0 = off. |
| `V5_PRESTATIES_POORT_PCT` | number (%) | `0` | General threshold for the load of a port (in or out, relative to the line speed); only for physical ports with a known speed and a reliable rate. 0 = off. |
| `V5_PRESTATIES_FOUT_PM` | number (per min) | `10` | General threshold for errors on a port (in + out, per minute); back to normal after 2 rounds below half. 0 = off. |
| `V5_PRESTATIES_DREMPEL_N` | number (rounds) | `3` | A threshold only triggers after this many rounds in a row above it (1 to 20); back to normal after 2 rounds below the limit minus 5 percentage points. |
| `V5_PRESTATIES_MELD` | on/off | `0` | Also send thresholds (and back to normal) via ntfy, Telegram and webhook, the monitoring channels: one message per round. 0 = only in the panel and the log. |
| `V5_PRESTATIES_MELD_UUR` | number (per hour) | `2` | At most this many performance messages per hour. A separate counter: monitoring notifications don't count and are never held back by it. |
| `V5_PRESTATIES_METING_D` | number (d) | `14` | How many days each individual measurement (device, port, share) is kept; the hourly summary is kept 400 days. 0 = don't clean up. |
| `V5_PRESTATIES_OPNSENSE` | on/off | `1` | Measure the firewall automatically via the OPNsense API (memory without ARC, disks, cpu, bytes per interface, gateways with latency, jitter and loss). Requires OPN_URL and OPN_KEY. 0 = no. |
| `V5_PRESTATIES_PVE` | on/off | `1` | Measure Proxmox automatically (nodes, VMs, containers and storage) with one request per round, using PVE_URL and PVE_TOKEN. 0 = no. |
| `V5_PRESTATIES_OMADA` | on/off | `1` | Measure the APs of the Omada controller (cpu, memory, clients, channel utilisation per radio) from the snapshot of the network round, without an extra request. 0 = no. |
| `V5_PVE_PIN` | text | `—` | Fixed SHA-256 fingerprint of the Proxmox certificate (AB:CD:… or SHA256:<base64>). Invalid = don't connect. Empty = remember the certificate of the first contact and enforce it afterwards (the token is only sent after that check). |
| `V5_SNMP_TOESTELLEN` | list | `—` | Your SNMP devices as name@address[:port][/v3], separated by commas or spaces (max. 30), e.g. nas-north@192.168.1.40,switch-basement@10.0.0.2/v3. Address: IPv4, [IPv6] or a host name; v2c unless /v3. Never a community or password in here. |
| `V5_SNMP_COMMUNITY` | text · secret | `—` | Community for the v2c devices (the same for all). Empty = a v2c device is not read ('community not set'). Sent in plain text over the network: prefer v3, and never 'public' or 'private'. |
| `V5_SNMP_GEBRUIKER` | text | `—` | SNMPv3 user (USM) for the devices with /v3, the same for all. Not a secret, but the export masks it. |
| `V5_SNMP_AUTHPROT` | choice | `SHA` | SNMPv3 authentication protocol (only with V5_SNMP_AUTHPASS). SHA is SHA-1. Choices: MD5, SHA, SHA224, SHA256, SHA384, SHA512. |
| `V5_SNMP_AUTHPASS` | text · secret | `—` | Password for SNMPv3 authentication (at least 8 characters). Empty = noAuthNoPriv. |
| `V5_SNMP_PRIVPROT` | choice | `AES` | SNMPv3 encryption (only with V5_SNMP_PRIVPASS): AES (AES-128), DES (outdated) or - (none). Choices: AES, DES, -. |
| `V5_SNMP_PRIVPASS` | text · secret | `—` | Password for SNMPv3 encryption (authPriv; also requires V5_SNMP_AUTHPASS). Empty = authNoPriv. |
| `V5_SNMP_TIMEOUT_S` | decimal (s) | `2.0` | How long to wait for one SNMP answer (0.5 to 10 s); each request is retried once. |
| `V5_SNMP_MAX_POORTEN` | number | `128` | At most this many ports per SNMP device (lo, veth, docker and bridges don't count); at most 512 across all devices together. |

## Discovery, roles and map

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_ONTDEK` | on/off | `1` | Main switch of discovery (panel 🗺️ Map): each round one inventory from what the report already knows (ARP, Omada, switches and APs, inspector, SNMP, this server), a role per device and monitors per role. 0 = off. |
| `V5_ONTDEK_INTERVAL_S` | number (s) | `900` | Time between two discovery rounds in the worker (300 to 86400 s). 'Discover now' in 🗺️ Map can run at most once per 10 min. |
| `V5_ONTDEK_ACTIEF` | text | `eigen` | Range of the active network scan: own (the networks of this server), off, or a comma list of CIDRs or VLAN numbers. The scan is not in this version: shown only; off also refuses 'Scan now'. |
| `V5_ONTDEK_BEWAAK_ROLLEN` | list | `server,nas,camera` | Roles monitored by default (from confidence 0.6), with monitors according to the role (ping, SSH, SMB, HTTPS, RTSP, IPP); new ones only if the device was seen in the last 24 h. On or off per device in 🗺️ Map; not automatic for a changing MAC address. |
| `V5_ONTDEK_MAX_MON` | number | `60` | At most this many role monitors in monitoring (0 to 300); whatever exceeds it is not created. 0 = no role monitors. |
| `V5_ONTDEK_VERGEET_D` | number (d) | `180` | A device not seen for this many days disappears from the inventory (7 to 3650); a device with a changing MAC address already after 14 days, unless you gave it a role, name, choice or note. |
| `V5_KAART_GROEP_N` | number | `25` | More than this many loose devices in one network are grouped per role on the map (5 to 500); devices with a changing MAC address are always together in one group. |

## Configuration management: versions, diffs and rules

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_CONFIG` | on/off | `1` | Main switch of configuration management (panel 🗂️ Configuration): versions of config.xml, the switches and Omada, with the diff and the rules. Read only, secrets are never stored. 0 = off. |
| `V5_CONFIG_INTERVAL_MIN` | number (min) | `60` | How often config.xml is downloaded and the extra switch pages and the Omada settings are read (15 to 1440 min). |
| `V5_CONFIG_OPNSENSE` | on/off | `1` | Keep versions of the firewall's config.xml. The API user needs the 'Diagnostics: Configuration History' privilege. 0 = no. |
| `V5_CONFIG_SWITCH` | on/off | `1` | Keep versions of the Easy Smart switches, from the ordinary network read (no extra login). 0 = no. |
| `V5_CONFIG_SWITCH_EXTRA` | on/off | `1` | Also read the switch's extra configuration pages (IP, IGMP, LAG, mirror port, QoS, bandwidth, storm, MTU VLAN, port VLAN), once per interval. 0 = only the ordinary pages. |
| `V5_CONFIG_OMADA` | on/off | `1` | Keep versions of the Omada controller (site, networks, profiles, ACLs, WLANs and SSIDs, device list), from the ordinary read. 0 = no. |
| `V5_CONFIG_VERSIES` | number | `100` | At most this many versions per source (10 to 1000); the newest, a pinned one and one still referenced by a rule state are always kept. |
| `V5_CONFIG_BEWAAR_D` | number (d) | `365` | A version older than this many days is deleted during daily maintenance (30 to 3650), except the newest and a pinned one. |
| `V5_CONFIG_DETECTIES` | on/off | `1` | A violated rule becomes a detection (claim netwerk_beleid, weight 0: never an incident). 0 = no detections. |
| `V5_CONFIG_MELD` | on/off | `1` | One notification (push, ntfy, webhook) when a rule is violated, and one when it is fine again. 0 = no notifications. With an active notification policy for this source, ext59 takes over sending (V5_MB_OVERNAME). |
| `V5_CONFIG_MELD_WIJZIGING` | on/off | `0` | Also notify when the configuration of a switch or of Omada changes (ext24 already reports the firewall). 1 = on. |
| `V5_CONFIG_MELD_UUR` | number | `4` | At most this many configuration management notifications per hour (1 to 60); the rest follows in one message as soon as allowed. |
| `V5_CONFIG_BEHEER_IF` | list | `—` | Firewall interfaces that count as management (key like lan or opt3, or the description), comma-separated. Empty = the networks with the role 'management' in VLAN policy. |
| `V5_CONFIG_MAX_MB` | number (MB) | `16` | Largest config.xml that is downloaded (1 to 32 MB); larger = error 'config.xml larger than V5_CONFIG_MAX_MB'. |
| `OPN_KEY_CONFIG` | text · secret | `—` | Optional separate OPNsense API key (key) for downloading config.xml, with only the privileges 'Diagnostics: Configuration History' and 'System: Deny config write'. Empty = OPN_KEY. |
| `OPN_SECRET_CONFIG` | text · secret | `—` | Secret half for OPN_KEY_CONFIG; only used together with OPN_KEY_CONFIG (otherwise OPN_KEY and OPN_SECRET). |

## IP analysis: logins and connections per IP, CSV

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_AANM` | on/off | `1` | Main switch for collecting logins for 🔎 IP analysis (worker task 'aanmeldingen'): only read the logs and count per hour in werk.db. 0 = off; the Connections tab keeps working. |
| `V5_AANM_INTERVAL_MIN` | number (min) | `10` | How often logins are collected (5 to 60 min); each round only reads per source what was added since the previous round. |
| `V5_AANM_BEWAAR_D` | number (d) | `90` | How many days the counted logins (table aanm in werk.db, per hour) are kept (7 to 400); older is deleted during daily maintenance. |
| `V5_AANM_TERUG_D` | number (d) | `7` | How far the first read of a source looks back, where the source allows it (0 to 30 days); 0 = only what is added from the installation on. |
| `V5_AANM_BRONNEN` | list | `—` | Which sources are read, comma-separated from opnsense, openvpn, portaal, wireguard, server, proxmox, syslog, inspecteur and app. Empty = all; an unknown name is ignored. |
| `V5_AANM_SYSLOG_MB` | number (MB) | `50` | The first read of a remote syslog file (SYSLOG_DIR) starts at most this many MB before the end (1 to 500); after that only the new part is read. |
| `V5_AANM_MAX_REGELS` | number | `200000` | At most this many log lines per source per round (1000 to 2000000); the rest follows in the next round, the source then says 'truncated'. |
| `V5_ANALYSE_TIJD_S` | number (s) | `10` | How long one query of 🔎 IP analysis (list, summary, graph) may take (2 to 60 s); after that it asks for a shorter period or a filter. |
| `V5_ANALYSE_CSV_MAX` | number | `100000` | At most this many rows in a CSV from 🔎 IP analysis (1000 to 1000000); after that a final line 'truncated'. With V5_EXPORT_ALLEEN_LAN=1 only from your own network. |

## Alert policy: escalation, schedules, e-mail, syslog rules and SNMP traps

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_MB` | on/off | `1` | Main switch of the notification core of 🚦 Notification policy (ext59). 0 = no policy, no schedules and no takeover; the existing notifications (ntfy, Telegram, webhook) stay as before. |
| `V5_MB_OVERNAME` | on/off | `1` | A source covered by an active policy (with a configured channel in step 1) no longer sends anything itself to ntfy, Telegram or webhook. 0 = both send (duplicate). |
| `V5_MB_BRONNEN` | list | `—` | Which sources create notifications, comma-separated from bewaking, prestaties, netwerk, configuratie, ai, syslog, trap and verslag. Empty = all; an unknown name is ignored. |
| `V5_MB_TIK_S` | number (s) | `30` | How often the notification watcher checks escalation (10 to 300 s): next step, repeat, delayed resolved message. |
| `V5_MB_BUNDEL` | number | `3` | If more than this many notifications go to the same channel in one tick (1 to 20), one bundled message is sent. |
| `V5_MB_MAX_UUR` | number (per hour) | `6` | Ceiling per channel per hour (1 to 200). For a taken-over source the strictest of this ceiling and the source's own applies (e.g. V5_BEWAKING_MELD_UUR). |
| `V5_MB_APP_DAG` | number (per 24 h) | `3` | Ceiling for the loud app channel (alarm in the Android app) per 24 h (0 to 50); 0 = app channel off. |
| `V5_MB_HEROPEN_MIN` | number (min) | `15` | If a problem returns within this many minutes after being resolved (0 to 240), the same notification reopens and no new message follows; the resolved message waits that long. |
| `V5_MB_TZ` | text | `<TZ>` | Time zone (IANA name) of the quiet and maintenance schedules. Empty or invalid = TZ, and without TZ the time zone of the system. |
| `V5_MB_VOORLOOP_S` | number (s) | `300` | This many seconds earlier (0 to 600) a maintenance schedule puts the affected monitors into maintenance. |
| `V5_MB_LINK` | url | `<WEB_URL>` | Address of the report in the messages (link to the notification) and for the ntfy button. Empty and no WEB_URL = no link lines and no ntfy buttons. |
| `V5_MB_NTFY_KNOPPEN` | choice | `auto` | ntfy button 🔕 1 h quiet (one-time code). auto = only if NTFY_URL points to a private address or NTFY_TOKEN is set; on; off. Acknowledging only works via the app, web push or the GUI. Choices: auto, aan, uit. |
| `V5_MB_RUW_EXTERN` | on/off | `0` | Also send log lines and trap values to ntfy, Telegram, webhook, web push and push_log (third parties). 0 = only rule name, host, count and time; the content is in the GUI and the app. |
| `V5_MB_RUW_EMAIL` | on/off | `0` | Also include the (redacted) log line in the e-mail. 0 = the e-mail only mentions rule name, host, count and time. |
| `V5_MB_BEWAAR_D` | number (d) | `180` | How many days resolved notifications (mb_melding in werk.db) are kept (30 to 730); the deliveries 90 days. |
| `V5_SMTP_HOST` | text | `—` | SMTP server for the e-mail channel (provider, relay of a Proxmox node or Microsoft 365). Empty = no e-mail ('not set'). |
| `V5_SMTP_POORT` | number | `587` | Port of the SMTP server (1 to 65535): 587 with starttls, 465 with ssl, 25 for a relay on your own network. |
| `V5_SMTP_TLS` | choice | `starttls` | Encryption to the SMTP server: starttls, ssl or geen (none). geen only to a private address and without a password. Choices: starttls, ssl, geen. |
| `V5_SMTP_GEBRUIKER` | text | `—` | User name to log in to the SMTP server. Empty = don't log in. |
| `V5_SMTP_WACHTWOORD` | text · secret | `—` | Password (e.g. an app password) for V5_SMTP_GEBRUIKER; never over an unencrypted connection. |
| `V5_SMTP_VAN` | text | `<V5_SMTP_GEBRUIKER>` | Sender (From) of the e-mails. Empty = V5_SMTP_GEBRUIKER. |
| `V5_SMTP_AAN` | list | `—` | Recipients of the e-mails, comma-separated (1 to 5 addresses, one message for all). Empty = no e-mail. The API only shows 'set' and the count. |
| `V5_SMTP_TIMEOUT_S` | number (s) | `15` | Timeout per connection to the SMTP server (3 to 60 s); after that error 'timeout' and a new attempt later. |
| `V5_SMTP_CA` | path | `—` | Own CA (PEM file) to verify the certificate of an internal mail server. Empty = the system's CAs. |
| `V5_PAS_SYSLOG` | on/off | `1` | Syslog rules in the notification watcher: read the files in SYSLOG_DIR and match them against the built-in and your own rules. 0 = off. |
| `V5_PAS_SYSLOG_S` | number (s) | `10` | How often the notification watcher reads the syslog files (5 to 300 s). |
| `V5_PAS_SYSLOG_MAX_REGELS` | number (lines) | `50000` | At most this many syslog lines per round (1000 to 1000000); the rest follows in the next round. |
| `V5_PAS_BEWAAR_D` | number (d) | `30` | How many days syslog rule hits and received traps are kept (7 to 400); for traps also at most 50 000 rows. |
| `V5_TRAP` | on/off | `0` | SNMP trap receiver (v1 and v2c) on UDP 162. The installer only sets up the socket with 1; also set V5_TRAP_COMMUNITY and reinstall. 0 = off. |
| `V5_TRAP_POORT` | number | `0` | Own UDP port (1024 to 65535) if the systemd socket on 162 is not there; devices then send to that port. 0 = only the socket. |
| `V5_TRAP_VAN` | list | `—` | Allowed trap senders (IPs or CIDRs, comma-separated). Empty = only private addresses, and only known devices then open a notification. |
| `V5_TRAP_ONBEKEND` | choice | `tel` | Traps from an allowed but unknown sender (not in V5_SNMP_TOESTELLEN, discovery or monitoring): tel = count only; bewaar = process normally. Without V5_TRAP_VAN an unknown sender never opens a notification. Choices: tel, bewaar. |
| `V5_TRAP_PER_MIN` | number (per minute) | `60` | At most this many traps per sender per minute (1 to 6000); at most 600 in total. Above that they are only counted. |
| `V5_TRAP_V1` | on/off | `1` | Accept SNMPv1 traps (translated according to RFC 3584). 0 = v2c only. |
| `V5_TRAP_COMMUNITY` | list · secret | `—` | Community (or communities) a trap must carry, comma-separated. Empty = every trap is unverified and never opens or closes a notification. |
| `V5_MF_AAN` | on/off | `1` | Notification filter (ext62): important messages right away to ntfy, Telegram and webhook, duplicates not again, the rest in one summary. 0 = every message right away, as before. |
| `V5_MF_DIRECT` | choice | `hoog` | From which severity a message is sent right away (ext62). kritiek = prio 5, hoog = 4, midden = 3, laag = the rest; recovery messages (🟢, back) are laag. Choices: kritiek, hoog, midden, laag. |
| `V5_MF_BUNDEL_U` | number (h) | `6` | Every how many hours the summary of the less urgent messages is sent (quiet, ntfy priority 2), only if something is waiting. 0 = no summary, only in the list (ext62). |
| `V5_MF_DUBBEL_MIN` | number (min) | `60` | The same message (numbers and addresses not counted) within this many minutes is not sent again, only counted. A more severe version is sent. 0 = off (ext62). |
| `V5_MF_STORM` | number | `5` | More than this many direct messages in 10 min = storm: the next ones (except critical) are combined into one storm message. 0 = off (ext62). |
| `V5_MF_STIL` | text | `—` | Quiet hours, e.g. 23-7: then only critical messages right away, the rest in one message after the quiet period. Empty = no quiet hours (ext62). |
| `V5_MF_RAPPORT_PRIO` | number | `2` | ntfy priority of the daily and weekly report (1 to 5; 2 = without sound) (ext62). |
| `V5_MF_ACTIE` | on/off | `0` | 1 = a new item with severity high but without 'action needed' goes into the summary instead of right away; high with action needed stays immediate (ext62). *(only 1 = on)* |
| `V5_MF_BEWAAR_D` | number (days) | `30` | How long the notification filter's list is kept (7 to 365 days) (ext62). |

## About & updates: version, self-update, ClusterForge, Buy Me a Coffee

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `AIV_UPDATE_REPO` | text | `jbogaert-labs/aiverslag` | GitHub repo (owner/name) where ℹ️ About & updates looks for new releases and downloads the installer of a release (aiverslag_install.sh + .sha256). |
| `AIV_TAAL` | choice | `nl` | Language of notifications (ntfy, Telegram, webhook, e-mail, webpush) and of what the AI writes: nl or en. You choose the screen language per browser in ℹ️ About & updates. A new installation sets en (nl with a Dutch system language). Choices: nl, en. |
| `AIV_SECURITY_CONTACT` | text | `—` | Contact in /.well-known/security.txt (mailto:… or https://…). Empty = report privately via the GitHub repo of AIV_UPDATE_REPO. |
| `AIV_STATUS_DIR` | path · internal | `/var/log/aiverslag` | Root-owned folder with the state of the self-update and the TLS backup (the web service only reads). Only for tests (1.8.4). |
| `AIV_UPDATE_AUTO` | on/off | `0` | 1 = the worker checks GitHub once a day for a newer release (only check, never install itself). Off by default: only check when you press the button. *(only 1 = on)* |
| `AIV_BMC_URL` | url | `—` | Link to Buy Me a Coffee (https://buymeacoffee.com/<name>) in ℹ️ About & updates. Empty = the built-in link (or no button). |
| `AIV_BEHEERD_DOOR` | text | `—` | clusterforge = this installation is updated by ClusterForge: self-update is then off and ℹ️ About shows the steps in ClusterForge. The file /etc/aiverslag.clusterforge does that too. |

## Worker, queue and measurements (V5)

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `V5_WERKER` | on/off | `1` | The worker that processes the task queue (export, AI analyst, packet capture, sources, inspection, network, maintenance). 0 = off: it stops immediately and tasks stay in the queue. |
| `V5_WERKER_DEADLINE_S` | number (s) | `1500` | Maximum duration of one worker turn: after that it takes no new task (the timer restarts it every 5 min). More than 1800 makes no sense: systemd stops the service after 30 min. |
| `V5_WACHTRIJ_DAGEN` | number (d) | `30` | How many days finished tasks in the queue (werk.db) and the export download log are kept; 0 = don't clean up. Note: the default differs (30 for the tasks, 90 for the download log). |
| `V5_MEET` | on/off | `1` | Performance measurements: duration of OPNsense, Ollama and feed calls, database queries, web routes and tasks, summarised in werk.db (performance in the GUI and the export). 0 = measure nothing. |
| `V5_MEET_DB` | on/off | `1` | Also time every database query (SQLite); only if V5_MEET is on. 0 = less overhead, no query times. |
| `V5_MEET_FLUSH_S` | decimal (s) | `300` | How often the web service writes its measurements to werk.db (minimum 10 s; invalid = 300); other processes write at the end of their run or task. |
| `V5_PRESTATIE_DAGEN` | number (d) | `90` | How many days the performance measurements (table prestatie in werk.db) are kept; older is deleted during the worker's daily maintenance. 0 = don't clean up. |
| `V5_TEST_RUN_ACTIEF` | choice · internal | `—` | Test hook: 1 = the worker acts as if the hourly run is running (no GPU tasks), 0 = as if it is not; empty = real check (systemd, meta, progress). Choices: 0, 1. |
| `V5_TEST_VOLGENDE_RUN` | decimal · internal | `—` | Test hook: time (epoch seconds) of the next hourly run for the worker instead of the systemd timer; GPU tasks only start if it is more than 10 min away. Empty = real timer. |

## Backups

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `BACKUP_DIR` | path | `/opt/aiverslag/backups` | Folder for the nightly backups of LabSentry (code, databases, env, units, nginx, certificates). The installer sets it to AIV_DATA when relocating. |
| `BACKUP_UUR` | number (hour of the day) | `3` | The first analysis run at or after this hour makes the day's backup; if the last one is older than 36 h, immediately. *(empty = error at startup; invalid = error at startup)* |
| `BACKUP_HOUDEN` | number | `14` | Number of backups kept, locally and in BACKUP_KOPIE; older ones are deleted. *(empty = error at startup; invalid = error at startup)* |
| `BACKUP_TEST_DAGEN` | decimal (d) | `7` | This often the hourly run reads the newest backup back into a temporary folder (decrypt, unpack, herstel.sh, integrity_check of every database) to prove it can be restored (ext49). Nothing is restored. 0 = off. |
| `BACKUP_WACHTWOORD` | text · secret | `—` | Encrypts every backup with AES-256 (openssl, .enc); you need it to restore. Empty = unencrypted (costs points in the security score). |
| `BACKUP_KOPIE` | path | `—` | Folder (e.g. a NAS mount) to which every backup and herstel.sh are copied; BACKUP_HOUDEN are kept there too. Empty = no copy. |
| `BACKUP_SCP` | text | `—` | Extra copy via scp to user@host:/path, without password prompt (SSH key required). Empty = no scp. |
| `CFG_BACKUP_DIR` | path | `/opt/aiverslag/config_backups` | Folder for the daily copy of OPNsense's config.xml (complete, including secrets; files 0600). Insight reads the newest copy and also looks in <AIV_DATA>/config_backups. |
| `CFG_BACKUP_KEEP` | number | `30` | Number of config.xml copies kept; older ones are deleted. *(empty = error at startup; invalid = error at startup)* |

## Paths, service and internal helper variables

| Setting | Type | Default | Explanation |
|---|---|---|---|
| `TZ` | text | `<system time zone>` | Time zone of the times in the report, e.g. Europe/Brussels; every service picks it up when it starts. |
| `SCHIJF_WACHTER` | on/off | `1` | Disk watchdog: one alert when the disk with the data is almost full, and no more packet capture or export when it threatens to fill up. 0 = off (ext60). |
| `SCHIJF_WAARSCHUW_PCT` | number (%) | `85` | From this usage of the disk with the data one alert follows (ext60). |
| `SCHIJF_STOP_PCT` | number (%) | `92` | From this usage packet capture and export no longer start (ext60). |
| `SCHIJF_MELD_U` | number (h) | `12` | As long as the disk stays above the limit, at most one alert per this many hours (ext60). |
| `AIV_DATA` | path | `<AIV_DIR>` | Folder for the data (databases, inzicht.d, feeds, backups), separate from the code; the installer sets it when relocating (e.g. /var/lib/aiverslag). Empty = everything in the code folder. |
| `DB` | path | `/opt/aiverslag/verslag2.db` | Path of verslag2.db, the database of the hourly analysis; the installer sets it when relocating. Note: the default differs (Insight: <AIV_DATA>/verslag2.db). |
| `WERK_DB` | path | `<AIV_DATA>/werk.db` | Path of werk.db (V5: queue, measurements, prompt log, export, tuning, analyst, pcap, network). A path outside AIV_DATA is not writable under the systemd sandboxing. |
| `FEED_DIR` | path | `<AIV_DATA>/feeds` | Folder with the downloaded threat lists and geo data; the installer sets it when relocating. Note: the v1 lists (ext23) use /opt/aiverslag/feeds when unset. |
| `AIV_DIR` | path · internal | `/opt/aiverslag` | Folder of the code; only for installer and tests, not in the env file. Note: kern/ uses the folder containing the code when unset. |
| `AIV_ENV` | path · internal | `/etc/aiverslag.env` | Path of the settings file itself; only useful as an environment variable (installer, tests), not in the file. |
| `AIV_NGINX` | path · internal | `/etc/nginx` | Folder of the nginx configuration; server_name lines of the LabSentry site count as allowed host names. Set by installer and tests. |
| `AIV_SYSTEMCTL` | text · internal | `systemctl` | Command the web service and worker use to start or query the systemd services; test hook. |
| `AIV_GH_STAAT` | path · internal | `/var/lib/aiverslag-github` | State folder of github_sync.sh (laatste.json), a script for the development server. Set by tests. |
| `AIV_TIJDENS_INSTALLATIE` | on/off · internal | `0` | 1 = the smoke test runs during an installation (set by the ext59 installer): the notification watcher is stopped then, so --v14 also accepts 'old'. Not in the env file. *(only 1 = on)* |
| `AIV_SS` | text · internal | `ss` | Command the notification watcher (ext59) uses to check who already uses UDP port 162 (ss -lunp); test hook. |
| `AIV_SYSTEMD` | path · internal | `/etc/systemd/system` | Folder checked (besides /lib and /usr/lib/systemd/system) for whether a systemd unit exists; test hook. |
| `AIV_SYSTEMD_RUN` | path · internal | `/run/systemd/system` | If this folder exists, systemd is running and the web service starts runs, the 10-minute task and the worker via systemd; otherwise as its own process. Test hook. |
| `AIV_MEET_BRON` | text · internal | `?` | Process name in the performance measurements for processes that don't name themselves (web, run, worker and cli do). |
| `INZ_NU` | number · internal | `<real time>` | Test hook: a fixed Unix time (seconds) that Insight and the V5 queue use as 'now'. Empty = the real clock. Never set on the real server. |
| `INZ_GEO_TEST` | text · internal | `—` | Test hook: any non-empty value (including 0) allows country and ASN files with fewer than 1000 IPv4 ranges, which are otherwise rejected as an error. |
