# OAOZline

A local web tool written in Python. It uses only the standard library (Python 3.7+), so there's nothing to install.

## Run

```
python server.py            # or double-click start.cmd
```

Open http://127.0.0.1:5190/ (use `--port` to pick another port).

## Layout

- `server.py`: HTTP server that serves `public/` and the API: `/api/health`, and `/api/splunk/search`, which runs a search on the Splunk REST API (port 8089) for "Run in Splunk". It only accepts calls from this page, and passwords are never stored or logged.
- `public/`: the page (`index.html`, `style.css`, `app.js`, plus `splunk.js`, the Splunk query builder, `mask.js`, the data masking engine, and `trace.js`, which rebuilds API calls from RequestLogging lines)

## Test

```
node tests/splunk.test.js            # Splunk query builder
node tests/mask.test.js              # data masking engine
node tests/trace.test.js             # API trace parser
python -m unittest discover tests    # server, against a fake Splunk
```
