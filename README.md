# OAOZline

A local web tool written in Python. It uses only the standard library (Python 3.7+), so there's nothing to install.

## Run

```
python server.py            # or double-click start.cmd
```

Open http://127.0.0.1:5190/ (use `--port` to pick another port).

## Layout

- `server.py`: HTTP server with the API (`/api/health`, `/api/echo`) that also serves `public/`
- `public/`: the page (`index.html`, `style.css`, `app.js`)
