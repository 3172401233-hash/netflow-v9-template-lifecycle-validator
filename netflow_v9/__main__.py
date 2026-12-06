"""Allow ``python -m netflow_v9`` to invoke the CLI."""

from .cli import main

raise SystemExit(main())
