"""Run the API from a terminal: ``python -m app``.

Equivalent to ``uvicorn app.main:app --host 0.0.0.0 --port 8000``.
Set ``PORT`` / ``HOST`` to override the defaults.
"""

import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        workers=1,
    )
