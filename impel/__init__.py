"""impel - RPC coercion surface mapper.

Linux-native, impacket-based tooling for RPC authentication-coercion surface.
  enum      fingerprint which coercion interfaces are reachable  (live)
  validate  fire a method at a listener you control; confirm coercion (live)
  research  / defend build on top.

impel drives a machine account into authenticating where you point it, then
confirms it happened. It never relays.
"""

__version__ = "0.2.0"
