# front

The front of a host (colinrozzi/host): one Theater actor that owns :443 and :80, terminates TLS, routes requests by host and path to the services root runs, and checks colin's login before private routes. It replaces Caddy's job on server3. A package started by root from a reviewed manifest; see host's PLAN.md.
