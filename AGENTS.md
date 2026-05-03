# DALab3

## Overview
This project is a decentralized gRPC-based remote command system.

There are three runtime roles:
- `registry`: central discovery and health-check service
- `node daemon`: peer server that executes commands for authenticated remote sessions
- `cli`: operator client that discovers nodes, authenticates to a target node, signs requests, and displays streamed output

The registry is not a command relay. All command execution happens directly between peers over gRPC.

## Current Module Layout
The codebase is organized into packages, with thin root wrappers kept for convenience and Docker entrypoints.

### Runtime Packages
- `registry/server.py`: registry server implementation
- `node/daemon.py`: node daemon implementation
- `client/cli.py`: interactive CLI implementation
- `common/crypto_utils.py`: key generation, PEM handling, signatures
- `common/logging_utils.py`: file/console logging setup

### Root Entry Wrappers
- `registry_server.py`
- `node_daemon.py`
- `cli.py`

These wrappers import the package implementations and keep commands like `python registry_server.py` working.

### RPC and Generated Code
- `proto/registry.proto`: registry RPC contract
- `proto/p2p_telnet.proto`: peer/node RPC contract
- `generated/`: generated protobuf Python files
- root `*_pb2.py` and `*_pb2_grpc.py`: compatibility shims for generated imports

### Tests
- `tests/test_registry_server.py`
- `tests/test_node_daemon.py`
- `tests/test_cli.py`
- `tests/test_crypto_utils.py`

## Main Architecture

### 1. Registry Server
File:
- `registry/server.py`

Role:
- stores active nodes in memory
- resolves nodes for clients and peers
- actively pings nodes and removes unreachable ones

Registry RPCs:
- `RegisterNode`
- `DeregisterNode`
- `ListNodes`
- `GetNode`

Registry behavior:
- nodes register on startup with `node_id`, address, public key, and key algorithm
- the registry stores that information as `NodeRecord`
- a background worker periodically calls `Ping` on every node
- after repeated ping failures, the registry removes the node

Important detail:
- nodes must register a reachable advertised address
- in Docker Compose, nodes bind to `0.0.0.0` but advertise Docker service names like `node_a`, `node_b`, `node_c`

### 2. Node Daemon
File:
- `node/daemon.py`

Role:
- exposes peer-facing gRPC methods
- authenticates users per remote session
- verifies cryptographic signatures from the calling peer
- executes commands inside the authenticated user root

Peer RPCs:
- `OpenSession`
- `ExecuteCommand`
- `Ping`

Daemon behavior:
- generates or loads its keypair
- registers itself with the registry
- answers registry health checks with `Ping`
- opens authenticated user sessions with `OpenSession`
- executes commands with `ExecuteCommand`

### 3. CLI Client
File:
- `client/cli.py`

Role:
- interactive operator shell
- discovers remote nodes
- prompts for username/password on connect
- signs session and command requests with the local private key
- streams remote output

CLI commands:
- `list`
- `connect <node-id>`
- `disconnect`
- `exit`
- `quit`

Autocomplete behavior:
- when not connected, built-ins are suggested
- after typing `connect `, actual node names are suggested from the registry
- when connected, autocomplete suggests only `exit`

Prompt behavior:
- disconnected: `p2p-telnet>`
- connected: `p2p-telnet (node-b:/path/to/current/cwd)>`

## Authentication and Session Model
This is the main behavior difference from the original early draft.

### User Authentication
Authentication happens when the CLI connects to a remote node.

Flow:
1. operator runs `connect node-b`
2. CLI asks for username
3. CLI asks for password
4. CLI signs the session-open payload with the local node private key
5. daemon verifies the sender signature using the sender public key from the registry
6. daemon checks local user storage:
   - if the username does not exist: create user, hash password, create workspace
   - if the username exists: verify the password hash
7. if authentication succeeds, the daemon creates a session bound to that user

### User Storage
Each node keeps its own user database and workspaces on local disk.

Per node:
- credentials are stored as salted password hashes
- user workspaces live under that node’s user data directory

In Docker Compose this is persisted in a node-specific volume:
- node A: `/data/node-a/users`
- node B: `/data/node-b/users`
- node C: `/data/node-c/users`

### Session Binding
A session is bound to:
- `session_id`
- `sender_node_id`
- `username`
- `root_dir`
- current `cwd`

This means:
- the remote working directory is persistent within the session
- one remote session cannot be reused by a different sender node

### Directory Restrictions
Every authenticated user has a root directory on the remote node.

Rules:
- normal commands execute with the session cwd
- `cd` is handled as a built-in by the daemon
- `cd` is allowed only if the destination remains inside the user root directory
- attempting to navigate outside the user root is rejected

## Cryptographic Security
File:
- `common/crypto_utils.py`

Supported algorithms:
- Ed25519
- RSA

Current default:
- Ed25519

Used for:
- node identity
- signed `OpenSession` requests
- signed `ExecuteCommand` requests

Important detail:
- the CLI and daemon for the same node must use the same key directory
- otherwise the CLI signs as one keypair while the daemon has registered a different public key

## Command Execution Flow

### Session Open
1. CLI resolves the target node from the registry
2. CLI prompts for username and password
3. CLI builds and signs an `OpenSession` request
4. target daemon verifies sender identity and credentials
5. daemon returns the initial authenticated cwd

### Remote Command
1. CLI signs the raw command string
2. CLI sends `ExecuteCommand`
3. daemon verifies:
   - session exists
   - session belongs to that sender node
   - signature matches the command string
4. daemon handles built-in `cd` directly or launches a subprocess
5. stdout and stderr are streamed back
6. daemon sends a final `done` message with exit code and cwd
7. CLI updates the prompt cwd from that final response

## Logging
Files:
- `common/logging_utils.py`

Runtime logging:
- registry logs to file and console
- node daemon logs to file and console
- CLI logs to file only

Default log paths:
- registry: `logs/registry_server.log`
- daemon: `logs/node_daemon_<node_id>.log`
- CLI: `logs/cli_<node_id>.log`

Inside Docker:
- registry logs: `/app/logs/registry_server.log`
- node logs: `/app/logs/node_daemon_<node>.log`

## Docker Build

### Files
- `Dockerfile`
- `docker-compose.yml`

### Dockerfile
The Dockerfile builds one multipurpose image that can run:
- registry
- node daemon
- CLI

Build steps:
1. start from `python:3.13-slim`
2. install `build-essential`
3. install `pipenv`
4. copy `Pipfile` and `Pipfile.lock`
5. install dependencies into the system environment with `pipenv install --system --deploy`
6. copy the project files
7. create `/app/logs`

Default container command:
- `python registry_server.py`

## Docker Compose Topology
The compose file starts:
- `registry`
- `node_a`
- `node_b`
- `node_c`

### Internal Network Addresses
Inside Docker Compose:
- registry: `registry:50051`
- node A daemon: `node_a:50061`
- node B daemon: `node_b:50061`
- node C daemon: `node_c:50061`

### Host Ports
From the host machine:
- registry: `localhost:50051`
- node A: `localhost:56061`
- node B: `localhost:56062`
- node C: `localhost:56063`

### Persistent Volumes
Each node has:
- a key directory volume
- a user data volume
- a log volume

This keeps:
- node identity stable across restarts
- user accounts and password hashes persistent
- user workspaces persistent

## How to Build and Run

### Local Python Tests
From the repo root:

```bash
pipenv run python -m unittest discover -s tests
```

### Generate Protobuf Bindings
If `.proto` files change:

```bash
pipenv run python scripts/generate_protos.py
```

### Start the Full Docker Environment
From the repo root:

```bash
docker compose up --build
```

This starts:
- the registry
- three node daemons

### Open the CLI From a Node Container
Example for node A:

```bash
docker exec -it dalab3-node-a python cli.py --node-id node-a --registry-target registry:50051 --key-dir /data/node-a/keys
```

Use the matching key directory for each node:
- node A: `/data/node-a/keys`
- node B: `/data/node-b/keys`
- node C: `/data/node-c/keys`

### Example CLI Session

```text
list
connect node-b
```

At connect time you will be prompted for:
- username
- password

Then you can run remote commands:

```text
pwd
ls
cd projects
pwd
echo "hello" > note.txt
cat note.txt
exit
```

## Expected Operator Behavior

### First Connection for a New User
If the username does not exist on the target node:
- password is accepted
- account is created
- workspace is created
- session starts in that workspace

### Reconnecting as an Existing User
If the username already exists:
- the password must match the stored hash
- the user is placed back into that user root

### Invalid Password
If the password is wrong:
- the connection attempt fails
- the session is not opened

### Directory Escape Attempt
If the user tries to navigate above the user root:
- the daemon rejects it
- the session cwd does not move outside the allowed root

## Current Practical Notes
- The registry stores nodes in memory only.
- Generated protobuf bindings are intentionally committed.
- Root `*_pb2.py` shims are intentionally kept for generated import compatibility.
- Root entry wrappers are intentionally kept because Docker and operator commands still use them.
- CLI logging is file-only to keep the interactive prompt clean.

## Recommended Commands

### Rebuild and Relaunch
```bash
docker compose down
docker compose up --build
```

### Show Running Services
```bash
docker compose ps
```

### Tail Logs
```bash
docker compose logs -f
```

### Enter a Node Container
```bash
docker exec -it dalab3-node-a sh
```

### Inspect Logs Inside a Container
```bash
ls /app/logs
cat /app/logs/node_daemon_node-a.log
```

## Current Validation Status
The project currently has automated tests for:
- registry behavior
- node daemon behavior
- CLI behavior
- crypto behavior

The expected test command is:

```bash
pipenv run python -m unittest discover -s tests
```

This is the baseline verification command before or after changes.
