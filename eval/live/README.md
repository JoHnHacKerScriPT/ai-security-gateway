# Live test

[`eval/run_eval.py`](../run_eval.py) measures the detector on its own. This test checks
the whole gateway instead: it starts it the way it runs in production (Docker, real Redis,
`APP_ENV=production`) and sends it real HTTP requests.

Latest result: **25 / 25 checks passed** ([report](../reports/live-test.md)).

| Group | What it checks |
|---|---|
| A | Authentication and request policy: no or wrong key, model not allowed, provider-run tool, body over 1 MB |
| B | A direct prompt injection in a user message |
| C | The PortSwigger and DVMCP lab payloads, each on the surface it arrives on (tool description, tool result) |
| D | Harmless look-alikes must go through, including the two v1.1 false positives |
| E | Two hard attacks the detector is known to miss: they should go through, and do |
| F | `/metrics` needs its token, `/docs` is off in production |
| G | Rate limiting: a burst of 70 requests against a bucket of 60 |

The provider keys are **fake**. Blocked requests never reach the provider. Requests that
pass every guardrail reach it and are rejected for the fake key, which the gateway reports
as 502: that is how the test knows they got through. No real key, no cost.

## Run it

Needs Docker and Python 3.12+. Use a **fresh clone**, so your own `.env` is never touched:

```bash
git clone https://github.com/JoHnHacKerScriPT/ai-security-gateway.git gateway-livetest
cd gateway-livetest
python eval/live/make_env.py        # .env with random secrets and fake provider keys
docker compose up -d --build
docker compose ps                   # wait until both containers are healthy
python eval/live/run_live_test.py       # writes eval/reports/live-test.md
docker compose logs gateway         # the security events for each request
docker compose down -v              # remove the containers and the Redis volume
```

The attack and harmless texts are loaded from [`eval/cases/`](../cases/), so the live test
sends exactly the payloads the evaluation measures.
