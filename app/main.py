from fastapi import FastAPI

app = FastAPI(title="DevSecOps Demo API")

ITEMS = [
    {"id": 1, "name": "item-alpha"},
    {"id": 2, "name": "item-beta"},
    {"id": 3, "name": "item-gamma"},
]


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/items")
def list_items():
    return {"items": ITEMS}


# INTENTIONAL: demonstra detecção de eval() pelo Semgrep (regra dangerous-eval)
def dangerous_eval(expression: str):
    return eval(expression)  # noqa: S307 - intencional para demo de segurança
