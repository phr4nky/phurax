# Dev Services

With the `devservices` feature and Docker running, missing infrastructure starts by itself in dev
and test:

| Service  | Image                          | Notes                                             |
|----------|--------------------------------|---------------------------------------------------|
| Database | see [Databases](databases.md)    | sets `db.url` (SQLite needs no container)         |
| Redis    | `redis:7-alpine`               | sets `redis.url`                                  |
| Keycloak | `quay.io/keycloak/keycloak:26.4` | realm `phurax`, client `phurax-app`, users `alice/alice` (admin, user) and `bob/bob` (user) |

Containers are reused across restarts. Remove them with
`docker rm -f $(docker ps -aq --filter label=phurax.devservice)`.

PostgreSQL, MySQL, SQL Server, Oracle and the Keycloak administrator get a random password when
their container is created. It reaches `docker run` through the environment, never the command
line; a reused container keeps it, and `docker inspect phurax-<project>-<service>` shows it.
Containers made by earlier versions with the fixed password are recreated once (their dev data is
lost once). The realm's test users (`alice`/`alice`, `bob`/`bob`) stay known, and Redis, NATS,
Kafka, MongoDB and Cassandra run without authentication. Ports are bound to 127.0.0.1, which does
not keep out other accounts of the same machine: on a shared machine, switch Dev Services off
(`devservices.enabled = false`).

Get a token for the dev realm:

```sh
curl -s -d grant_type=password -d client_id=phurax-app -d username=alice -d password=alice \
  http://localhost:<port>/realms/phurax/protocol/openid-connect/token
```
