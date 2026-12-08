# Telos Lang

### A Research Prototype for Policy-as-Code and Systems Security

<p align="center">
  <img src="https://img.shields.io/badge/Language-Rust-orange?style=for-the-badge&logo=rust" />
  <img src="https://img.shields.io/badge/Backend-LLVM-blueviolet?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Research-Z3%20%2F%20BPF-00b894?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Version-0.1.0--rc1-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

[![CI](https://github.com/nevinshine/telos-lang/actions/workflows/ci.yml/badge.svg)](https://github.com/nevinshine/telos-lang/actions/workflows/ci.yml)

> [!NOTE]
> **Project Status: FROZEN — December 2026**
>
> Telos Lang is preserved as a research prototype. Active development has been paused as the research focus moves toward Linux kernel security and operating-system security.
>
> This repository documents the `v0.1.0-rc1` research implementation. Some architectural features remain experimental or represent intended design goals. It is not a production-ready compiler, security runtime, or enforcement system.

---

## What is Telos Lang?

Telos is an experimental, strongly typed systems-language project exploring how application logic and security policies could be expressed together.

Traditional systems software commonly separates application logic from security enforcement. Developers write an application and configure external mechanisms such as Linux Security Modules, SELinux, AppArmor, or other policy systems separately.

Telos explores a different approach: declaring security-related information alongside program logic and investigating how compiler infrastructure could translate those declarations into system-level enforcement components.

The prototype explores several areas:

- A custom `.telos` language and parser.
- Security labels and information-flow checking.
- Intent declarations for policy-oriented programs.
- LLVM-based code-generation paths.
- Experimental eBPF LSM and XDP code generation.
- Z3-backed constraint checking.
- Experimental RISC-V code generation and hypervisor-related interfaces.

**Telos is a research experiment, not a general-purpose programming language or a production security compiler.**

---

## Project Status and Current Implementation

The repository contains several compiler and code-generation components, but they do not currently form a complete end-to-end host-plus-kernel compilation pipeline.

The following describes the actual CLI paths in the current source.

| Command | Current behaviour | Output |
|---|---|---|
| `new` | Creates a basic `.telos` source template | A `.telos` file |
| `check` | Parses the source and runs the IFC type checker | Validation result |
| `verify` | Runs IFC checking and generates the experimental BPF sandbox object | `bpf_sandbox.o` |
| `build` | Runs IFC checking, an experimental resource-state check, and the RISC-V host code-generation path | `output.o` |

### Important implementation boundaries

**`telosc verify`**

The command initializes the BPF target and invokes the BPF sandbox code generator. The generated object includes experimental LSM and XDP code-generation components.

The BPF-specific SMT verification block inside `bpf.rs` is currently disabled. Consequently, a successful `verify` invocation should not be interpreted as a completed formal proof of the generated BPF programs.

The command also does not load or attach the generated programs to the running kernel.

**`telosc build`**

The current build path initializes the `riscv64-unknown-elf` target and emits a RISC-V object file.

It passes an empty BPF-hook list to the host code generator and explicitly skips eBPF generation in this path. Therefore, the current `build` command does not produce the unified x86-64/AArch64 host executable with embedded BPF sandbox described in the original architecture.

The host code generator also supports only a limited subset of the language's statements and expressions.

**Z3 verification**

Z3 is used in the prototype's information-flow constraints and in an experimental resource-state model. The latter is limited to a small set of operations, including `socket_open` and `socket_close`. It is not a general proof of program correctness, memory safety, or arbitrary execution paths.

---

## Current Architecture

The following diagram represents the implemented CLI paths rather than the original intended end-to-end design.

```mermaid
flowchart TD
    A[".telos Source File"] --> B["Lexer and Parser"]
    B --> C["Abstract Syntax Tree"]

    C --> D["IFC Type Checker"]

    D --> E["telosc check"]
    D --> F["telosc verify"]
    D --> G["telosc build"]

    F --> H["Experimental BPF Code Generation"]
    H --> I["bpf_sandbox.o"]

    G --> J["Experimental Z3 Resource-State Check"]
    J --> K["RISC-V Host Code Generation"]
    K --> L["output.o"]
```

The original architecture explored a unified compilation model in which application logic and kernel security policy would be compiled together. That integration remains a research direction rather than a completed feature of the current CLI.

---

## Information Flow Control (IFC)

One of the central research areas in Telos is integrating security labels into the language's type-checking process.

The prototype defines three security labels:

| Label | Intended meaning |
|---|---|
| `Public` | Publicly accessible data |
| `Tainted` | Data requiring additional tracking |
| `Secret` | Sensitive data |

The type checker evaluates label relationships and checks whether data flows violate the declared security boundaries.

### Explicit data-flow checking

Variables can be declared with security-aware types.

```rust
fn core_evaluation() -> Void {
    let critical_token: Secret<String> = "/etc/shadow";

    // Intended to be rejected by the IFC checker.
    let external_socket: Public<String> = critical_token;
}
```

The type checker evaluates the relationship between the source and destination labels and reports an explicit-flow violation when a more restricted value is assigned to a less restricted destination.

### Implicit control-flow checking

The prototype also maintains a program-counter security context while processing conditional and loop bodies.

This is intended to detect cases where a secret condition influences a public variable through control flow.

```rust
fn implicit_leak() -> Void {
    let internal_eval: Secret<I64> = 1;
    let outbound_telemetry: Public<I64> = 0;

    if internal_eval {
        // Intended to be rejected because the assignment
        // occurs inside a Secret-controlled context.
        outbound_telemetry = 1;
    }
}
```

The implementation uses a security-label environment and a control-context stack to construct label constraints.

These checks cover the constructs handled by the current frontend. They should not be interpreted as a proof of complete non-interference for arbitrary programs.

### Declassification

The prototype includes a `declassify` expression with an algorithm-name whitelist.

The current whitelist includes:

- SHA-256
- SHA-384
- SHA-512
- AES-GCM
- AES-256-GCM
- HMAC-SHA256
- ChaCha20-Poly1305
- Ed25519

Example:

```rust
fn declassify_example() -> Void {
    let token: Secret<String> = "API_KEY_12345";

    let hash: Public<String> = declassify(token, "SHA-256");
}
```

**Implementation limitation:** the current type checker validates the supplied algorithm name and changes the resulting security label. This is not an implementation of the cryptographic operation itself, nor does it prove that the data has actually been transformed securely.

---

## Experimental BPF and XDP Code Generation

The repository contains LLVM-based code-generation components for Linux BPF.

### BPF LSM

The BPF generator contains experimental code for LSM hook sections including:

- `lsm/socket_connect`
- `lsm/file_open`

It also defines prototype BPF maps and a ring buffer structure for event reporting.

The current implementation has important limitations:

- Intent declarations are not yet translated into populated enforcement policies by the BPF generator.
- The `emit_sandbox` implementation currently does not use its intent input.
- Some hook logic uses placeholder data extraction rather than a complete production implementation.
- Generated BPF objects are not automatically loaded or attached by the `verify` command.
- The BPF-specific SMT verification block remains disabled.

### XDP

The repository also contains an experimental XDP bridge generator.

It explores packet parsing and map-based allow/drop decisions through an XDP program section.

This component is a code-generation prototype. It is not a validated, production-ready network enforcement dataplane.

---

## Z3 and Constraint Checking

Z3 is used in the prototype's security-analysis components.

### IFC constraints

The type checker represents security labels as ordered values and constructs constraints for assignments, return values, and control-flow contexts.

These constraints are evaluated using Z3.

### Experimental resource-state model

The `verify_smt.rs` module contains a resource-state model that tracks operations such as:

- `socket_open`
- `socket_close`

The model attempts to check a closed-resource invariant when a function exits.

This is a narrow experimental model. It does not establish general temporal correctness, prove all execution paths, or verify arbitrary LLVM basic blocks.

### BPF verification status

The BPF-specific SMT verification implementation in `bpf.rs` is currently commented out. A successful `telosc verify` run therefore does not establish that every generated BPF instruction or hook has been formally verified.

---

## Additional Research Components

The repository contains several other experimental components.

| Component | Research purpose | Current scope |
|---|---|---|
| `bootstrap.rs` | Explore embedding and loading BPF programs during initialization | Prototype implementation; current build path supplies no BPF hooks |
| `pipelock.rs` | Explore event synchronization and MCP-oriented telemetry | Experimental |
| `aarm_crypto.rs` | Explore SipHash-based forensic receipt generation | Experimental |
| `heki/` | Explore hypervisor-facing integration | Experimental |
| `xdp.rs` | Explore XDP code generation | Experimental |

These components document research directions and implementation experiments. Their presence does not imply a complete or validated integrated system.

---

## Getting Started

### Prerequisites

- Rust stable toolchain
- LLVM 15 development toolchain
- A compatible C/C++ build environment
- Linux is the recommended development environment

The compiler uses `inkwell` with the LLVM 15 feature and the Rust Z3 binding with static linking enabled.

### Clone the repository

```bash
git clone https://github.com/nevinshine/telos-lang.git
cd telos-lang/telosc
```

### Build the compiler

```bash
cargo build
```

### Run the CLI

```bash
# Create a new policy source file
cargo run -- new example

# Parse and run the IFC type checker
cargo run -- check tests/hello_world.telos

# Run the experimental BPF code-generation path
cargo run -- verify tests/hello_world.telos

# Run the experimental RISC-V build path
cargo run -- build tests/hello_world.telos
```

### Generated artifacts

Depending on the command and its execution path:

| Artifact | Description |
|---|---|
| `bpf_sandbox.o` | Experimental BPF object generated by the `verify` path |
| `output.o` | RISC-V-targeted object generated by the `build` path |

These are object files, not a complete deployed application and kernel-enforcement system.

Root privileges are not required for the current compiler commands. The current CLI does not attach the generated BPF programs to the running kernel.

---

## Demonstration Scripts

The repository preserves three original demonstration scripts:

```bash
./demo_1_ifc.sh
./demo_2_z3.sh
./demo_3_bpf.sh
```

They correspond to the original research demonstrations:

| Script | Original demonstration topic |
|---|---|
| `demo_1_ifc.sh` | Explicit and implicit information-flow checks |
| `demo_2_z3.sh` | Z3-related verification experiment |
| `demo_3_bpf.sh` | BPF code-generation experiment |

These scripts are retained as historical development artifacts. Their printed descriptions include intended capabilities and should not be treated as evidence of completed BPF SMT verification, automatic BPF attachment, or end-to-end enforcement.

---

## Project Structure

```text
telos-lang/
├── telosc/
│   ├── src/
│   │   ├── main.rs
│   │   ├── parser.rs
│   │   ├── typecheck.rs
│   │   ├── codegen/
│   │   │   ├── mod.rs
│   │   │   ├── host.rs
│   │   │   ├── bpf.rs
│   │   │   ├── xdp.rs
│   │   │   ├── bootstrap.rs
│   │   │   ├── verify_smt.rs
│   │   │   ├── pipelock.rs
│   │   │   └── aarm_crypto.rs
│   │   └── heki/
│   ├── tests/
│   │   ├── hello_world.telos
│   │   ├── e2e_policy.telos
│   │   ├── ifc_fail.telos
│   │   ├── ifc_implicit.telos
│   │   ├── declassify_pass.telos
│   │   ├── declassify_fail.telos
│   │   ├── loops_pass.telos
│   │   ├── loops_fail.telos
│   │   ├── intent_syntax.telos
│   │   ├── pipelock_sync.telos
│   │   └── cli_test.rs
│   └── Cargo.toml
├── demo_1_ifc.sh
├── demo_2_z3.sh
├── demo_3_bpf.sh
├── THREAT_MODEL.md
├── RELEASE_NOTES.md
└── README.md
```

---

## Original Engineering Direction

The project originally explored a broader compiler architecture built around the following stages.

<details>
<summary><b>Frontend and Information Flow Control</b></summary>

- Lexer and recursive-descent parser for `.telos` files.
- Typed abstract syntax tree.
- `Secret`, `Tainted`, and `Public` security labels.
- Explicit and implicit information-flow checking.
- Intent declarations and policy-oriented source constructs.

</details>

<details>
<summary><b>LLVM and Kernel Code Generation</b></summary>

- Host-side LLVM code-generation experiments.
- BPF LSM hook generation.
- BPF map and ring-buffer structures.
- Experimental XDP bridge generation.
- Prototype bootstrap and embedding infrastructure.

</details>

<details>
<summary><b>Constraint Checking</b></summary>

- Z3-backed IFC label constraints.
- Experimental resource-state checking.
- Research into applying SMT constraints to generated system code.

</details>

<details>
<summary><b>Systems Integration Research</b></summary>

- Pipelock event synchronization.
- AARM forensic receipt experiments.
- HEKI hypervisor-facing integration.
- Exploration of compiler-to-kernel security interfaces.

</details>

The original dual-target architecture remains useful as a record of the project's research direction. It should not be confused with the implementation currently reached by the CLI.

---

## Intended Architecture

The broader design goal was to investigate a compiler that could eventually coordinate:

1. Application logic in a host execution environment.
2. Security intent declarations in the source language.
3. Kernel-level policy components generated through BPF.
4. Constraint checking before code generation.
5. A controlled initialization path for installing required enforcement components.

The intended security model was to prevent application logic from proceeding when its required enforcement environment could not be established.

The current repository does not complete this end-to-end design. The host and BPF paths remain separate experimental code-generation components.

---

## Threat Model and Limitations

Telos explores compiler-assisted security mechanisms, but the current implementation does not establish production security guarantees.

### Current research scope

- Security-label checking for supported language constructs.
- Explicit and control-context information-flow constraints.
- Algorithm-name validation for declassification expressions.
- Experimental resource-state constraints.
- Prototype BPF LSM and XDP code generation.

### Known limitations

- The host code generator does not yet implement all language statements and expressions. In particular, several constructs such as declarations, assignments, conditionals, and loops are currently not lowered into equivalent host instructions.
- The current `build` path targets RISC-V bare-metal output rather than a unified Linux host-plus-BPF executable.
- The current build path passes an empty BPF-hook list to the bootstrap component.
- BPF intent declarations are not yet translated into fully populated enforcement policies.
- The BPF-specific SMT verification block is disabled.
- The resource-state model covers a narrow set of operations and is not a general temporal-logic proof.
- The declassification whitelist does not perform the named cryptographic transformation.
- BPF and XDP code generation have not been established as production-ready enforcement mechanisms.
- The repository does not provide a validated, end-to-end runtime deployment path.

The prototype does not claim comprehensive memory safety, complete non-interference, protection against all kernel vulnerabilities, or resistance to hardware and microarchitectural side channels.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the original threat-model document. Its broader guarantee statements should be read in the context of the implementation limitations described above.

---

## Related Systems Research

Telos Lang was developed in the context of a broader systems-security research portfolio.

The following projects explore related areas, but they are separate repositories and should not be understood as a single production-integrated system.

| Project | Research area |
|---|---|
| [Atlas](https://github.com/nevinshine/atlas) | Experimental operating-system development |
| [Sentinel Runtime](https://github.com/nevinshine/sentinel-runtime) | Runtime security, Seccomp, and eBPF LSM |
| [Sentinel-CC](https://github.com/nevinshine/sentinel-cc) | Compiler-assisted execution integrity |
| [Sentinel VMI](https://github.com/nevinshine/sentinel-vmi) | Virtual-machine introspection and memory monitoring |
| [Hyperion XDP](https://github.com/nevinshine/hyperion-xdp) | eBPF/XDP network dataplane research |
| [Telos Runtime](https://github.com/nevinshine/telos-runtime) | AI-agent runtime security research |

---

## Development

From the compiler directory:

```bash
cd telosc

# Check the Rust project
cargo check

# Build the compiler
cargo build

# Run the test suite
cargo test

# Show test output
cargo test -- --nocapture
```

Test results depend on the local LLVM toolchain and build environment. No production-readiness claim is made by the presence of these tests.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

<p align="center">
  <b>Telos Lang</b> — <em>Exploring the boundary between language design and systems security.</em>
</p>
