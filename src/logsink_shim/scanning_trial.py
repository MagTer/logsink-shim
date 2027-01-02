"""Throwaway: a planted path injection, to see the code scanning rule refuse it. Not for merging."""

from fastapi import FastAPI

trial = FastAPI()


@trial.get("/trial")
def read_file(name: str) -> str:
    with open("/srv/trial/" + name, encoding="utf-8") as handle:
        return handle.read()
