# Telos Threat Model and Implementation Limitations

## Purpose

This document describes the security goals, implemented checks, and known limitations of Telos Lang `v0.1.0-rc1`.

Telos explores compiler-assisted information-flow checking, policy-oriented source constructs, constraint checking, and experimental Linux BPF code generation.

The current implementation is a research prototype. Its checks and code-generation components do not establish production security guarantees or constitute a complete end-to-end enforcement system.

The distinction between implemented functionality and intended architecture is important throughout this document.

---

## 1. Implemented Security-Related Checks

### 1.1 Information Flow Control (IFC)

The compiler contains a security-label type checker using three labels:

- `Public`
- `Tainted`
- `Secret`

The type checker represents these labels as ordered values and constructs constraints to evaluate permitted information flows.

The current implementation checks supported language constructs, including:

- Variable declarations.
- Variable assignments.
- Function return values.
- Conditional control-flow contexts.
- Loop control-flow contexts.
- Declassification expressions.

For explicit flows, the checker evaluates whether the destination label is at least as restrictive as the source label.

For control-flow contexts, the checker maintains a program-counter label stack. Conditions influence the effective security context used when checking assignments and returns within supported conditional and loop bodies.

These mechanisms are intended to identify explicit and selected implicit information-flow violations.

**Limitations**

The implementation is scoped to the language constructs and analysis paths currently supported by the type checker. It does not establish complete non-interference, analyze every possible information channel, or prove that arbitrary programs cannot disclose sensitive information.

### 1.2 Declassification

The compiler contains a whitelist of accepted algorithm names for `declassify` expressions.

The current whitelist includes:

- SHA-256
- SHA-384
- SHA-512
- AES-GCM
- AES-256-GCM
- HMAC-SHA256
- ChaCha20-Poly1305
- Ed25519

The type checker validates the supplied algorithm name and treats an accepted declassification expression as producing a `Public` label.

**Limitations**

The current implementation does not perform the named cryptographic operation or verify that the input has actually been transformed securely. Whitelist validation alone does not establish safe declassification.

The security consequences of a declassification decision remain outside the guarantees of the current prototype.

### 1.3 Z3 Constraint Checking

Telos uses the Z3 solver in its type-checking and experimental verification components.

The IFC type checker constructs constraints over security labels and evaluates them using Z3.

The `verify_smt.rs` module also contains an experimental resource-state model. It tracks selected operations, including:

- `socket_open`
- `socket_close`

The model represents resource state transitions and attempts to check a closed-resource invariant when functions exit.

**Limitations**

This resource-state model is narrow and does not constitute general temporal-logic verification, full control-flow verification, or proof of arbitrary program correctness.

The current `telosc build` path invokes this resource-state check.

The BPF-specific SMT verification block in `codegen/bpf.rs` is currently disabled. Therefore, successful BPF code generation must not be interpreted as a formal proof of the generated BPF program.

---

## 2. Experimental Kernel Code Generation

### 2.1 BPF LSM

The repository contains experimental LLVM code-generation components for Linux BPF LSM hooks, including:

- `lsm/socket_connect`
- `lsm/file_open`

It also contains prototype BPF map and ring-buffer structures.

**Limitations**

The current implementation does not establish a complete policy-enforcement pipeline:

- Intent declarations are not yet translated into fully populated enforcement policies.
- The BPF generator currently does not use its intent input.
- Some hook logic uses placeholder data extraction.
- The BPF-specific SMT verification implementation is disabled.
- The `verify` command generates a BPF object but does not load or attach it to the running kernel.

The generated object should therefore be treated as an experimental code-generation artifact, not a validated security boundary.

### 2.2 XDP

The repository contains an experimental XDP code-generation component that explores packet parsing and map-based allow/drop decisions.

This component is not a validated production network-enforcement dataplane.

No guarantees are made about its compatibility, correctness, performance, or security when deployed on real network interfaces.

---

## 3. Fail-Closed Bootstrap

The repository contains a bootstrap-generation component in `codegen/bootstrap.rs`.

It explores using LLVM global constructors to initialize generated code and, when supplied with BPF hook data, construct BPF load and attachment operations.

However, the current CLI build path does not complete the intended host-plus-BPF integration.

In particular:

- `telosc build` currently selects the `riscv64-unknown-elf` target.
- The current `DualCompiler::compile` path creates an empty BPF-hook list.
- BPF generation is explicitly skipped in this build path.
- The resulting build does not establish a Linux host executable containing and loading the generated BPF security policies.

Consequently, the intended fail-closed execution model is an architectural research direction, not a demonstrated security guarantee of the current build.

---

## 4. Current CLI Behaviour

The security properties of Telos must be understood in the context of the actual command paths.

| Command | Current implementation |
|---|---|
| `telosc check` | Parses the source and executes the IFC type checker. |
| `telosc verify` | Executes IFC checking and generates the experimental BPF sandbox object. The BPF-specific SMT verification block is disabled. |
| `telosc build` | Executes IFC checking, the experimental resource-state check, and the RISC-V host code-generation path. BPF generation is skipped. |

The current commands do not provide a complete workflow that compiles an application, proves its kernel policy safe, loads that policy into Linux, and guarantees that application execution depends on successful enforcement.

---

## 5. Out-of-Scope Threats and Known Limitations

Telos `v0.1.0-rc1` does not claim protection against the following threats.

### 5.1 Host-Side Memory Safety and Denial of Service

The prototype does not establish memory safety or resource safety for arbitrary generated host applications.

It does not provide general protection against:

- Memory exhaustion.
- Excessive CPU consumption.
- Unbounded resource allocation.
- Application-level denial of service.
- Incorrect host-side program logic.

Host applications remain subject to the behaviour and limitations of their execution environment.

### 5.2 Kernel and BPF Security

The current BPF code-generation components have not been established as a complete or production-ready kernel security mechanism.

The project does not guarantee:

- Correct enforcement of every declared intent.
- Complete BPF verifier compatibility.
- Freedom from kernel or BPF program vulnerabilities.
- Successful attachment of generated programs.
- Protection when the generated policies are not loaded or enforced.

### 5.3 Declassification Exploitability

The type checker accepts declassification expressions based on an algorithm-name whitelist.

It does not prove that a declassification decision is appropriate, that a cryptographic transformation was performed, or that sensitive information cannot be reconstructed from the resulting public data.

### 5.4 Hardware and Microarchitectural Side Channels

Hardware and microarchitectural attacks, including Spectre-class vulnerabilities, are outside the scope of the current implementation.

Telos does not provide protections against timing, speculative-execution, cache-based, or other processor-level side channels.

### 5.5 Compromised Execution Environments

Telos does not establish protection against a compromised compiler toolchain, malicious dependencies, a compromised host operating system, or a hostile execution environment.

---

## 6. Security Claims Summary

| Area | Current status | Security interpretation |
|---|---|---|
| Explicit IFC checks | Implemented for supported constructs | Scoped label checking |
| Implicit IFC checks | Implemented for selected control-flow contexts | Not a complete non-interference proof |
| Declassification | Algorithm-name whitelist validation | Does not perform cryptographic transformations |
| Z3 resource-state model | Experimental | Limited resource-state checking |
| BPF LSM generation | Experimental | Not validated end-to-end enforcement |
| XDP generation | Experimental | Not validated network enforcement |
| BPF SMT verification | Disabled in current code | No BPF formal-verification guarantee |
| Fail-closed bootstrap | Prototype component | Not integrated into the current Linux host-plus-BPF build path |

---

## 7. Overall Security Position

Telos Lang `v0.1.0-rc1` is a research prototype exploring the intersection of language design, information-flow control, SMT-based checking, LLVM code generation, and Linux kernel security interfaces.

Its implementation demonstrates selected mechanisms and architectural experiments, but it does not establish a production-ready security compiler or runtime.

The repository should be interpreted as a record of research implementation and intended design directions. Any stronger security property requires additional implementation, testing, verification, and end-to-end evaluation.
