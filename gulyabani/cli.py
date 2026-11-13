"""Command line entry point: `gulyabani scan` (filled in by later tasks)."""

import typer

app = typer.Typer(help="Gulyabani: guards AI code editors from bad extensions.")


@app.callback()
def main() -> None:
    """Gulyabani command line tool."""


if __name__ == "__main__":
    app()
