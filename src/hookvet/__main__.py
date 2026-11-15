"""``python -m hookvet`` runs the same CLI as the ``hookvet`` entry point."""

from .cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
