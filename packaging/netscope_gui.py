"""PyInstaller entry point: the desktop app, or the CLI when the first argument is 'cli'.

One executable serves both, so the capture capabilities only have to be set on one file.
"""
import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["cli"]:
        from netscope.cli import main as cli_main
        sys.exit(cli_main(sys.argv[2:]))
    from netscope.gui.app import main
    sys.exit(main())
