"""napExec - NetExec automation orchestrator.

An independent automation layer built on top of NetExec (nxc). napExec runs a
phased set of checks across every protocol, validates credentials safely, and
aggregates *what actually worked* (valid logins, local-admin access, notable
findings) into clean, report-ready output.

napExec is NOT affiliated with or endorsed by the NetExec project. It shells out
to the `nxc` binary you already have installed and parses its results. Use it
only against systems you are explicitly authorized to test.
"""

__version__ = "0.2.0"
__all__ = ["__version__"]
