"""Package-name intelligence: popularity lists, edit distance, typosquat detection."""

from __future__ import annotations

from dataclasses import dataclass

# Curated list of well-known packages used as typosquat reference targets.
# Deliberately larger than the demo fixtures so real-world scans get useful hints.
POPULAR: dict[str, tuple[str, ...]] = {
    "pypi": (
        "requests", "numpy", "pandas", "flask", "django", "scipy", "pytest",
        "fastapi", "uvicorn", "pydantic", "httpx", "aiohttp", "boto3", "botocore",
        "setuptools", "wheel", "pip", "six", "urllib3", "certifi", "idna",
        "charset-normalizer", "pyyaml", "click", "rich", "tqdm", "beautifulsoup4",
        "lxml", "pillow", "matplotlib", "seaborn", "scikit-learn", "torch",
        "torchvision", "tensorflow", "transformers", "huggingface-hub", "openai",
        "anthropic", "langchain", "streamlit", "gradio", "sqlalchemy", "alembic",
        "redis", "celery", "attrs", "jinja2", "werkzeug", "packaging", "toml",
        "tomli", "loguru", "typer", "black", "ruff", "mypy", "flake8", "pylint",
        "coverage", "virtualenv", "pipenv", "poetry", "cryptography", "paramiko",
        "psutil", "requests-oauthlib", "python-dotenv", "protobuf", "grpcio",
        "sympy", "networkx", "polars", "duckdb", "pymongo", "psycopg2-binary",
        "mysqlclient", "gunicorn", "starlette", "orjson", "ujson", "tenacity",
        "arrow", "pendulum", "python-dateutil", "pytz", "tabulate", "colorama",
    ),
    "npm": (
        "lodash", "express", "react", "react-dom", "axios", "typescript",
        "next", "vue", "svelte", "vite", "webpack", "esbuild", "rollup",
        "babel", "prettier", "eslint", "jest", "vitest", "mocha", "chai",
        "commander", "yargs", "chalk", "debug", "dotenv", "uuid", "zod",
        "mongoose", "sequelize", "prisma", "pg", "mysql2", "redis", "ioredis",
        "socket.io", "ws", "cors", "helmet", "body-parser", "cookie-parser",
        "morgan", "winston", "pino", "nodemon", "ts-node", "tsx", "eslint-config-next",
        "node-fetch", "undici", "superagent", "got", "form-data", "minimist",
        "yargs-parser", "moment", "dayjs", "date-fns", "rxjs", "immer",
        "redux", "zustand", "mobx", "tailwindcss", "postcss", "autoprefixer",
        "sass", "less", "styled-components", "framer-motion", "three",
        "d3", "echarts", "chart.js", "marked", "markdown-it", "sanitize-html",
        "cheerio", "puppeteer", "playwright", "sharp", "jimp", "multer",
        "bcrypt", "bcryptjs", "jsonwebtoken", "passport", "express-session",
        "async", "bluebird", "glob", "micromatch", "semver", "tar", "mkdirp",
    ),
}


@dataclass(frozen=True)
class TyposquatHit:
    target: str
    distance: float
    kind: str  # "separator" | "edit-distance"

    @property
    def confidence(self) -> str:
        if self.kind == "separator" or self.distance <= 1:
            return "high"
        return "medium"


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (handles adjacent transpositions)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    la, lb = len(a), len(b)
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (
                prev2 is not None
                and i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def normalize_name(name: str) -> str:
    """Normalise separators/case so `req-uests` and `req_uests` collide."""
    return name.strip().lower().replace("_", "-").replace(".", "-")


def suggest_names(name: str, ecosystem: str, limit: int = 3) -> list[str]:
    """Nearest known popular names (for hallucinated-package hints)."""
    candidates = POPULAR.get(ecosystem, ())
    needle = name.strip().lower()
    if not needle or len(needle) > 60:
        return []
    scored = sorted(
        ((damerau_levenshtein(needle, target), target) for target in candidates),
        key=lambda x: (x[0], x[1]),
    )
    max_dist = max(2, min(4, len(needle) // 2 + 1))
    return [t for d, t in scored if d <= max_dist][:limit]


def typosquat_hits(name: str, ecosystem: str) -> list[TyposquatHit]:
    """Return known-package lookalikes for ``name`` (empty if name itself is popular)."""
    raw = name.strip()
    if raw.startswith("@"):  # scoped npm packages: skip for now
        return []
    lowered = raw.lower()
    popular = POPULAR.get(ecosystem, ())
    if lowered in popular:
        return []
    if len(lowered) < 4:
        return []
    norm = normalize_name(lowered)
    hits: list[TyposquatHit] = []
    for target in popular:
        if len(target) < 4:
            continue
        if norm == normalize_name(target):
            if lowered != target:
                hits.append(TyposquatHit(target=target, distance=0.0, kind="separator"))
            continue
        dist = damerau_levenshtein(lowered, target)
        if dist == 1 or (dist == 2 and len(lowered) >= 6 and len(target) >= 6):
            hits.append(TyposquatHit(target=target, distance=float(dist), kind="edit-distance"))
    hits.sort(key=lambda h: (h.distance, h.target))
    return hits


def best_typosquat(name: str, ecosystem: str) -> TyposquatHit | None:
    hits = typosquat_hits(name, ecosystem)
    return hits[0] if hits else None
