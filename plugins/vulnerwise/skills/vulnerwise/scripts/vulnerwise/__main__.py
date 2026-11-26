"""Entry point for ``python -m vulnerwise``; exits with the code from `vulnerwise.cli.main`."""

from vulnerwise.cli import main

raise SystemExit(main())
