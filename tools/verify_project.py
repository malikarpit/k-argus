#!/usr/bin/env python3
"""
tools/verify_project.py — Canonical Repository Verification Suite for K-ARGUS
Validates:
1. Core Problems specifications and formal invariants (P1–P13, 1,055 formal invariants)
2. Engineering Blueprint documents and all 26 ADRs
3. Roadmap phase consistency (ENG-00 to ENG-17, 4 increments, 10 exit gates)
4. Foundation documents and markdown cross-references in specs/
5. Cryptographic test suite execution (p13_recorder)
6. Scaffolded Cargo workspace (crates/), public docs/, and proto/ contracts
7. Confidentiality, zero-telemetry and secret-quarantine rules
"""

import os
import re
import sys
import glob
import hashlib
import unittest
import ast
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
SPECS = WORKSPACE / "specs"
CORE_PROBLEMS = SPECS / "core-problems"
FOUNDATION = SPECS / "foundation"
BLUEPRINT = SPECS / "engineering-blueprint"
TOOLS = WORKSPACE / "tools"
CRATES = WORKSPACE / "crates"
PUBLIC_DOCS = WORKSPACE / "docs"
PROTO = WORKSPACE / "proto"

# Reviewed public examples/documentation, never operational credentials.
# Exact published archive SHA-256 and file-byte comparisons are recorded in
# C01-B01-S02's sealed inventory. Sources: docs.rs/crate/{crate}/{version},
# including https://docs.rs/crate/pem/3.0.6. No directory or key-pattern waiver.
_PUBLIC_UPSTREAM_FILES = {
    "pem-3.0.6/README.md": "0f96e3ccaadcaa6b59c2947e7148e12c762865db05802ba2d2f5e7edf3a7fc30",
    "pem-3.0.6/benches/pem_benchmark.rs": "4c35fa1f0e33c100b947721ebee4746a6c8a9a9e470ac1b3d4098b932d302b04",
    "pem-3.0.6/src/lib.rs": "be6a429443a8687241f20f9bd2511614b9b8a150e52ed89e445960fbd2ae1906",
    "ed25519-2.2.3/src/pkcs8.rs": "bac999d6e9f48790857e63299c6cf6d570eda1a570e383813725ff8507a38fd8",
    "ed25519-dalek-2.2.0/src/lib.rs": "a419b059459147b7ba6a9e52aec77cac0eac6c3a667c6e92c15751ebac70bc5f",
    "pkcs8-0.10.2/README.md": "49fdb13fec069473cf11a797d4fe3dc2c3cb2c496652937ae7dab4a7b87cddfc",
    "pkcs8-0.10.2/src/traits.rs": "fe016f54123d8bdcfd728ccba902033eccd546457cdba0d4d51f17c589df108a",
    "rcgen-0.13.2/src/certificate.rs": "6b6fe40cee537c91a61d7e222815c35588fc5024cd2b055f0f1b69909ef50f4c",
    "rcgen-0.13.2/tests/util.rs": "1b3cd4922077872c7dc8b169680cc31a5de49610bdbf097f3d4bae1cf9f64f0a",
}
PUBLIC_FIXTURE_FILE_HASHES = {
    f"artifacts/roadmap-execution/C01-B01-S02/{prefix}/{name}": digest
    for prefix in (
        "vendor",
        "seed-cargo-home/registry/src/index.crates.io-1949cf8c6b5b557f",
    )
    for name, digest in _PUBLIC_UPSTREAM_FILES.items()
}

def log_pass(msg):
    print(f"  [\033[32mPASS\033[0m] {msg}")

def log_warn(msg):
    print(f"  [\033[33mWARN\033[0m] {msg}")

def log_fail(msg):
    print(f"  [\033[31mFAIL\033[0m] {msg}")

def verify_blueprint_docs():
    print("\n--- 1. Verifying Engineering Blueprint Documents (specs/engineering-blueprint) ---")
    required_blueprints = [
        "README.md",
        "01_ENGINEERING_ROADMAP.md",
        "02_REPOSITORY_ARCHITECTURE.md",
        "03_DECISION_REGISTER.md",
        "04_QUALITY_TESTING_DEBUGGING.md",
        "05_TRACEABILITY_AND_DONE.md",
        "06_INITIAL_BACKLOG.md",
        "07_CANONICAL_DOCUMENT_MAPPING.md",
        "08_REPO_WORKFLOW_AND_RELEASE.md",
        "09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md",
        "10_MVP_SHOWCASE_EXECUTION_ROADMAP.md",
        "11_CANONICAL_TECH_STACK_AND_ARCHITECTURE_MAP.md",
        "12_ENGINEERING_TEAM_WORK_ALLOCATION.md",
        "13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md",
    ]
    all_ok = True
    for doc in required_blueprints:
        p = BLUEPRINT / doc
        if p.is_file() and p.stat().st_size > 0:
            log_pass(f"Blueprint doc exists and non-empty: {doc} ({p.stat().st_size:,} bytes)")
        else:
            log_fail(f"Missing or empty blueprint doc: {doc}")
            all_ok = False
    return all_ok

def verify_foundation_docs():
    print("\n--- 2. Verifying Foundation Documents (specs/foundation) ---")
    required_foundation = [
        "00_Project_Ownership_Provenance_and_Authorship.md",
        "01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md",
        "02_System_Architecture_Trust_Model_and_Technical_Design_v2.md",
        "03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md",
        "04_Security_Trust_Threat_and_Containment_Model.md",
        "05_Evidence_Independence_Formal_Model.md",
        "06_Evidence_Event_and_Protocol_Specification.md",
        "DOCS_INDEX.md",
        "PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md",
    ]
    all_ok = True
    for doc in required_foundation:
        p = FOUNDATION / doc
        if p.is_file() and p.stat().st_size > 0:
            log_pass(f"Foundation doc exists: {doc} ({p.stat().st_size:,} bytes)")
        else:
            log_fail(f"Missing or empty foundation doc: {doc}")
            all_ok = False
    return all_ok

def verify_decision_register():
    print("\n--- 3. Verifying ADR Decision Register (ADR-0001 to ADR-0027) ---")
    p = BLUEPRINT / "03_DECISION_REGISTER.md"
    content = p.read_text(encoding="utf-8")
    all_ok = True
    for i in range(1, 28):
        adr_id = f"ADR-{i:04d}"
        if adr_id in content:
            log_pass(f"ADR registered: {adr_id}")
        else:
            log_fail(f"Missing ADR registration: {adr_id}")
            all_ok = False
    return all_ok

def verify_roadmap_structure():
    print("\n--- 4. Verifying Roadmap Structure, Increments, Phases & Gates ---")
    p = BLUEPRINT / "01_ENGINEERING_ROADMAP.md"
    content = p.read_text(encoding="utf-8")
    all_ok = True
    
    # 4 increments
    increments = ["MVP-0: Foundation", "MVP-1: Local Security Loop", "MVP-2: Distributed Mesh", "Post-MVP: Research & Release"]
    for inc in increments:
        if inc in content or inc.split(":")[0] in content:
            log_pass(f"Maturity increment present: {inc}")
        else:
            log_fail(f"Missing maturity increment: {inc}")
            all_ok = False

    # 18 phases: ENG-00 to ENG-17
    for phase_num in range(18):
        phase_id = f"ENG-{phase_num:02d}"
        if phase_id in content:
            log_pass(f"Roadmap phase defined: {phase_id}")
        else:
            log_fail(f"Missing roadmap phase: {phase_id}")
            all_ok = False

    # 10 exit gates
    exit_gates = [
        "G-SEC", "G-CONTRACT", "G-TEST", "G-OBS", "G-REPRO",
        "G-RESEARCH", "G-CHANGE", "G-PERF", "G-CONFID", "G-INV"
    ]
    for gate in exit_gates:
        if gate in content:
            log_pass(f"Cross-phase exit gate defined: {gate}")
        else:
            log_fail(f"Missing exit gate: {gate}")
            all_ok = False

    return all_ok

def verify_core_problems_and_invariants():
    print("\n--- 5. Verifying Core Problems Specifications & Invariants (specs/core-problems) ---")
    problem_configs = [
        ("01_Problem_1_Evidence_Object_Semantics.md", r"INV-E\d+", 7, "P1"),
        ("02_Problem_2_Independence_Definition.md", r"INV-IND-\d+", 11, "P2"),
        ("03_Problem_3_Dependency_Metric_Projection.md", r"INV-PROJ-\d+", 18, "P3"),
        ("04_Problem_4_Counterfactual_Action_Evaluation.md", r"(?:P4-[A-Z0-9]+|P4\.\d+-I\d+)", 100, "P4"),
        ("05_Problem_5_Capability_Bounded_Authorization.md", r"(?:INV-AUTH-\d+|P5\.\d+-[A-Z0-9]+)", 100, "P5"),
        ("06_Problem_6_Distributed_Security_State_Reconstruction.md", r"P6\.\d+-\d+", 100, "P6"),
        ("07_Problem_7_End_to_End_Safety_Composition.md", r"P7\.\d+-\d+", 100, "P7"),
        ("08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md", r"(?:P8-I\d+|P8\.\d+-I\d+)", 100, "P8"),
        ("09_Problem_9_Cross_Problem_Global_Security_Semantics.md", r"(?:P9-I\d+|P9\.\d+-I\d+)", 100, "P9"),
        ("10_Problem_10_Adversarial_Component_Testing.md", r"(?:INV-P10-\d+|INV-ADP-\d+)", 20, "P10"),
        ("11_Problem_11_Failure_and_Partition_Testing.md", r"INV-P11-\d+", 12, "P11"),
    ]

    all_ok = True
    total_invariants_counted = 0

    for filename, pattern, min_expected, label in problem_configs:
        path = CORE_PROBLEMS / filename
        if not path.is_file():
            log_fail(f"Missing problem spec: {filename}")
            all_ok = False
            continue

        content = path.read_text(encoding="utf-8")
        matches = set(re.findall(pattern, content))
        count = len(matches)
        total_invariants_counted += count

        if count >= min_expected:
            log_pass(f"{label} ({filename}): {count} matched invariant identifiers (min: {min_expected}); source scan only")
        else:
            log_fail(f"{label} ({filename}): only {count} invariants found, expected at least {min_expected}")
            all_ok = False

    # Problem 12 and 13 presence and size
    p12 = CORE_PROBLEMS / "12_Problem_12_Performance_and_Scalability.md"
    if p12.is_file() and p12.stat().st_size > 50000:
        log_pass(f"P12 (12_Problem_12_Performance_and_Scalability.md): validated specification presence ({p12.stat().st_size:,} bytes)")
    else:
        log_fail(f"P12 specification missing or truncated")
        all_ok = False

    p13 = CORE_PROBLEMS / "13_Problem_13_Empirical_Research_Evaluation.md"
    if p13.is_file() and p13.stat().st_size > 50000:
        log_pass(f"P13 (13_Problem_13_Empirical_Research_Evaluation.md): validated specification presence ({p13.stat().st_size:,} bytes)")
    else:
        log_fail(f"P13 specification missing or truncated")
        all_ok = False

    log_pass(f"Sum of per-spec matched identifier counts: {total_invariants_counted}; not a deduplicated proof count")
    return all_ok

def run_test_suites():
    print("\n--- 6. Running Repository Test Suites ---")
    if str(WORKSPACE) not in sys.path:
        sys.path.insert(0, str(WORKSPACE))
    loader = unittest.TestLoader()
    suite = loader.discover(str(TOOLS / "p13_recorder"), top_level_dir=str(TOOLS / "p13_recorder"))
    if (TOOLS / "adjudicate").exists():
        suite.addTests(loader.discover(str(TOOLS / "adjudicate"), pattern="test_*.py", top_level_dir=str(TOOLS / "adjudicate")))
    if (TOOLS / "traceability").exists():
        # L0 canonical ID/claim consistency only; no runtime invariant proof.
        suite.addTests(loader.discover(str(TOOLS / "traceability"), pattern="test_*.py", top_level_dir=str(TOOLS / "traceability")))
    if (TOOLS / "deployment").exists():
        suite.addTests(loader.discover(str(TOOLS / "deployment"), pattern="test_*.py", top_level_dir=str(TOOLS / "deployment")))
    if (TOOLS / "release").exists():
        suite.addTests(loader.discover(str(TOOLS / "release"), pattern="test_*.py", top_level_dir=str(TOOLS / "release")))
    if (WORKSPACE / "kernel" / "bpf" / "tests").exists():
        # Fake-tool build controls are portable; this does not load BPF.
        suite.addTests(loader.discover(str(WORKSPACE / "kernel" / "bpf" / "tests"), pattern="test_*.py", top_level_dir=str(WORKSPACE / "kernel" / "bpf" / "tests")))
    if (WORKSPACE / "testbed" / "scripts").exists():
        suite.addTests(loader.discover(str(WORKSPACE / "testbed" / "scripts"), pattern="test_*.py", top_level_dir=str(WORKSPACE / "testbed" / "scripts")))
    suite.addTests(loader.discover(str(TOOLS), pattern="test_secret_scan.py", top_level_dir=str(TOOLS)))
    runner = unittest.TextTestRunner(verbosity=1)
    result = runner.run(suite)
    if result.wasSuccessful():
        log_pass(f"Selected Python suites passed ({result.testsRun} discovered, {len(result.skipped)} skipped)")
        return True
    else:
        log_fail(f"Test suites failed: {len(result.failures)} failures, {len(result.errors)} errors")
        return False

def verify_scaffolded_architecture_and_contracts():
    print("\n--- 7. Verifying Scaffolded Repository Architecture & Contracts ---")
    required_paths = [
        # Root developer files
        ("README.md", "Root README documentation"),
        ("Makefile", "Developer command facade"),
        ("rust-toolchain.toml", "Rust toolchain configuration"),
        ("Cargo.toml", "Root Cargo workspace definition"),
        (".editorconfig", "Editor configuration"),
        ("CONTRIBUTING.md", "Contributor guidelines"),
        ("SECURITY.md", "Security disclosure policy"),
        
        # Public Docs hierarchy
        ("docs/README.md", "Public documentation landing page"),
        ("docs/architecture/overview.md", "Public architecture overview"),
        ("docs/getting-started/quickstart.md", "Public getting started guide"),
        ("docs/deployment/systemd.md", "Public deployment runbook"),
        ("docs/reference/protocols.md", "Public protocol reference"),
        
        # Protobuf wire schemas (in proto/ and contracts/)
        ("proto/kargus/v1/common.proto", "Public Common Protobuf schema"),
        ("proto/kargus/v1/observation.proto", "Public Observation Protobuf schema"),
        ("proto/kargus/v1/evidence.proto", "Public Evidence DSSE Protobuf schema"),
        ("proto/kargus/v1/proposal.proto", "Public Action proposal Protobuf schema"),
        ("proto/kargus/v1/capability.proto", "Public Capability token Protobuf schema"),
        ("proto/kargus/v1/audit.proto", "Public Action audit Protobuf schema"),
        ("contracts/protobuf/kargus/v1/common.proto", "Contracts Common Protobuf schema"),
        ("contracts/fixtures/valid_dsse_envelope.json", "Valid synthetic fixture"),
        ("contracts/fixtures/invalid_malformed_envelope.json", "Invalid synthetic fixture"),
        
        # Kernel eBPF LSM headers & sources
        ("kernel/bpf/include/kargus_process_anchor.h", "Process anchor C header"),
        ("kernel/bpf/include/kargus_bpf_common.h", "BPF common C header"),
        ("kernel/bpf/src/kargus_lsm_exec.bpf.c", "BPF LSM exec source"),
        ("kernel/bpf/Makefile", "Kernel BPF Makefile"),
        ("kernel/bpf/README.md", "Kernel BPF README"),
        
        # Cargo crates workspace
        ("crates/kargus-common/src/lib.rs", "kargus-common crate lib"),
        ("crates/kargus-ebpf/src/lib.rs", "kargus-ebpf crate lib"),
        ("crates/kargus-obs/src/main.rs", "kargus-obs crate main"),
        ("crates/kargus-assess/src/main.rs", "kargus-assess crate main"),
        ("crates/kargus-auth/src/main.rs", "kargus-auth crate main"),
        ("crates/kargus-pep/src/main.rs", "kargus-pep crate main"),
        ("crates/kargus-cli/src/main.rs", "kargus-cli crate main"),
        
        # Zone 2 C++20 Analytical Core (ADR-0002)
        ("services/kargus-assess/CMakeLists.txt", "Zone 2 C++ CMake build definition"),
        ("services/kargus-assess/src/main.cpp", "Zone 2 C++ analytical daemon main"),
        
        # Deployment & Sandboxing
        ("deploy/systemd/kargus-obs.service", "Zone 1 systemd unit"),
        ("deploy/systemd/kargus-assess.service", "Zone 2 systemd unit"),
        ("deploy/systemd/kargus-auth.service", "Zone 3 auth systemd unit"),
        ("deploy/systemd/kargus-pep.service", "Zone 3 pep systemd unit"),
        ("deploy/seccomp/kargus-assess.json", "Zone 2 seccomp filter"),
        
        # Native Packaging & Distribution (Day 26, ENG-16-B05)
        ("package/debian/control", "Debian package control metadata"),
        ("package/debian/postinst", "Debian postinst script"),
        ("package/rpm/kargus.spec", "RPM packaging spec sheet"),
        ("package/Makefile", "Packaging build Makefile"),
        ("tools/release/verify_package.py", "Package verification oracle"),
        
        # Continuous State Drift Reconciliation (Day 27, ENG-16-B06)
        ("services/kargus-assess/include/kargus/assess/reconciler.hpp", "Zone 2 C++ state reconciler header"),
        ("services/kargus-assess/src/reconciler.cpp", "Zone 2 C++ state reconciler source"),
        ("crates/kargus-pep/src/actuator/reconciliation.rs", "Zone 3E Rust PEP reconciliation actuator"),
        ("testbed/scripts/test_continuous_drift.py", "Continuous drift reconciliation test harness"),

        # Release Decision & Turnkey Reproducibility (Day 28, ENG-16 Exit Gate 10)
        ("tools/p13_recorder/generate_artifact_package.sh", "Turnkey reproducibility packager"),
        ("docs/reports/WEEK4_RELEASE_AND_PRODUCTION_REPORT.md", "Week 4 definitive release report"),
        ("RELEASE_DECISION.json", "Signed release decision document"),

        # Accepted receiver qualification and coordinator checkpoint records (presence only)
        ("crates/kargus-mesh/tests/test_remote_provenance_receiver.rs", "Scoped receiver qualification source"),
        ("docs/project-state/remote-provenance-receiver-qualification.md", "Scoped receiver evidence report"),
        ("docs/project-state/batches/C06-B01-REMOTE-RECEIVER-01.md", "Receiver task checkpoint record"),
        ("docs/project-state/h00-remote-receiver-integration.md", "H00 receiver integration report"),
        ("docs/project-state/batches/C00-B01-H00-07.md", "H00 receiver integration checkpoint record"),

        # Accepted persistent replay qualification and current coordinator status (presence only)
        ("crates/kargus-mesh/tests/test_persistent_receiver_restart.rs", "Persistent receiver qualification source"),
        ("docs/project-state/persistent-receiver-restart-qualification.md", "Persistent receiver qualification report"),
        ("docs/project-state/batches/C06-B03-PERSISTENT-REPLAY-01.md", "Persistent receiver task checkpoint"),
        ("docs/project-state/h00-persistent-replay-integration.md", "H00 persistent replay integration report"),
        ("docs/project-state/batches/C00-B01-H00-08.md", "H00 persistent replay integration checkpoint"),
        ("docs/project-state/current-execution-status.md", "Current bounded execution status"),

        # Root-reviewed parallel inventory/audit and current serial integration (presence only)
        ("docs/project-state/open-test-obligations.md", "Bounded open-test planning inventory"),
        ("docs/project-state/batches/C00-B03-TEST-INVENTORY-01.md", "Test inventory checkpoint"),
        ("crates/kargus-pep/tests/test_audit_identity_collision.rs", "Audit identity review source"),
        ("docs/project-state/audit-identity-collision-review.md", "Audit ambiguity reproduction review"),
        ("docs/project-state/batches/C01-B04-H08-AUDIT-COLLISION-01.md", "Audit review checkpoint"),
        ("docs/project-state/h00-parallel-results-integration.md", "H00 parallel results integration"),
        ("docs/project-state/batches/C00-B01-H00-09.md", "H00 parallel results checkpoint"),

        # Corrected duration-intake acceptance and serial coordinator checkpoint (presence only)
        ("tools/oracle/tests/test_cli_duration_strict.py", "Strict duration intake driver source"),
        ("docs/project-state/oracle-duration-strict-intake.md", "Duration intake scoped qualification report"),
        ("docs/project-state/batches/C01-B04-O10-DURATION-01.md", "Corrected duration task checkpoint"),
        ("docs/project-state/h00-duration-intake-integration.md", "H00 duration integration report"),
        ("docs/project-state/batches/C00-B01-H00-10.md", "H00 duration integration checkpoint"),

        # Accepted store ownership qualification and current coordinator checkpoint (presence only)
        ("crates/kargus-mesh/tests/test_persistent_store_ownership.rs", "Persistent store ownership test source"),
        ("docs/project-state/persistent-store-ownership-qualification.md", "Persistent store ownership report"),
        ("docs/project-state/batches/C06-B03-O22-LOCK-01.md", "Store ownership task checkpoint"),
        ("docs/project-state/h00-store-ownership-integration.md", "H00 store ownership integration report"),
        ("docs/project-state/batches/C00-B01-H00-11.md", "H00 store ownership integration checkpoint"),

        # Root-accepted final wrap outputs and automation closeout (presence only)
        ("crates/kargus-obs/tests/test_envelope_structure_cross_language.rs", "Shared envelope Rust qualification source"),
        ("tests/wire/envelope_structure/vectors.txt", "Shared envelope literal corpus"),
        ("tests/wire/envelope_structure/test_envelope_structure.cpp", "Shared envelope C++ qualification source"),
        ("tests/wire/envelope_structure/CMakeLists.txt", "Isolated envelope test build definition"),
        ("docs/project-state/cross-language-envelope-structure.md", "Scoped cross-language envelope report"),
        ("docs/project-state/batches/C03-B01-O16-ENVELOPE-01.md", "Shared envelope task checkpoint"),
        ("docs/project-state/mvp-completion-handoff.md", "Immutable MVP implementation handoff"),
        ("docs/project-state/batches/C00-B03-MVP-HANDOFF-01.md", "MVP handoff task checkpoint"),
        ("docs/project-state/automation-test-closeout.md", "Bounded testing automation phase closeout"),
        ("docs/project-state/batches/C00-B01-H00-12.md", "Final automation integration checkpoint"),

        # Testbed netns scripts
        ("testbed/netns/setup-two-node.sh", "Two-node netns setup script"),
        ("testbed/netns/teardown-netns.sh", "Two-node netns teardown script"),
    ]
    all_ok = True
    for rel_path, desc in required_paths:
        p = WORKSPACE / rel_path
        if p.is_file() and p.stat().st_size > 0:
            log_pass(f"{desc} verified: {rel_path} ({p.stat().st_size:,} bytes)")
        else:
            log_fail(f"Missing {desc}: {rel_path}")
            all_ok = False
    return all_ok

def _key_detector_assertion_spans(text, pattern):
    """Recognize header-only literals used by a Python sealer's negative guard.

    Exempt only each literal's exact match, never the assertion, file or directory.
    A key body in the same literal, another literal or a comment remains scanned.
    Invalid source and multi-line literals get no detector-code disposition.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return set()
    lines = text.splitlines(keepends=True)
    line_starts = []
    offset = 0
    for line in lines:
        line_starts.append(offset)
        offset += len(line)
    spans = set()
    for assertion in ast.walk(tree):
        if not isinstance(assertion, ast.Assert):
            continue
        literals = []
        for comparison in ast.walk(assertion.test):
            if not (isinstance(comparison, ast.Compare)
                    and len(comparison.ops) == 1
                    and isinstance(comparison.ops[0], ast.NotIn)
                    and isinstance(comparison.comparators[0], ast.Name)):
                continue
            literals.append(comparison.left)
        test = assertion.test
        # Some sealers reject header-prefixed lines rather than any substring.
        if (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
                and isinstance(test.operand, ast.Call)
                and isinstance(test.operand.func, ast.Name)
                and test.operand.func.id == "any" and len(test.operand.args) == 1
                and isinstance(test.operand.args[0], ast.GeneratorExp)):
            predicate = test.operand.args[0].elt
            if (isinstance(predicate, ast.Call) and isinstance(predicate.func, ast.Attribute)
                    and predicate.func.attr == "startswith" and len(predicate.args) == 1):
                prefixes = predicate.args[0]
                literals.extend(prefixes.elts if isinstance(prefixes, ast.Tuple) else [prefixes])
        for literal in literals:
            if not (isinstance(literal, ast.Constant)
                    and isinstance(literal.value, (str, bytes))
                    and literal.lineno == literal.end_lineno):
                continue
            value = literal.value
            if isinstance(value, bytes):
                value = value.decode("ascii", errors="replace")
            if not re.fullmatch(pattern, value):
                continue
            segment = ast.get_source_segment(text, literal)
            match = re.search(pattern, segment)
            if match is not None:
                # AST columns count UTF-8 bytes, while regex spans count characters.
                prefix = lines[literal.lineno - 1].encode("utf-8")[:literal.col_offset]
                start = line_starts[literal.lineno - 1] + len(prefix.decode("utf-8"))
                spans.add((start + match.start(), start + match.end()))
    return spans


def verify_confidentiality_and_quarantine():
    print("\n--- 8. Verifying Confidentiality, Zero-Telemetry & Secret Quarantine ---")
    # Patterns for potential secrets or disallowed external telemetry
    forbidden_patterns = [
        (r"-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----", "Raw private key block"),
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"https?://(?:www\.)?(?:google-analytics\.com|segment\.io|mixpanel\.com|sentry\.io)", "Disallowed external telemetry beacon"),
    ]
    all_ok = True
    checked_files = 0
    public_fixtures = 0
    detector_literals = 0
    # Scan text files in workspace except git, pycache, .DS_Store
    for root, dirs, files in os.walk(WORKSPACE):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "__pycache__", "target", "archive", "phase2-vm", "node_modules", ".venv", "build"}
        ]
        for fname in files:
            if fname.endswith((".md", ".py", ".rs", ".toml", ".json", ".yaml", ".yml", ".c", ".h", ".proto", ".service", ".sh")):
                fpath = Path(root) / fname
                checked_files += 1
                try:
                    raw = fpath.read_bytes()
                    text = raw.decode("utf-8", errors="ignore")
                    relative = fpath.relative_to(WORKSPACE).as_posix()
                    for pattern, desc in forbidden_patterns:
                        matches = list(re.finditer(pattern, text))
                        if matches:
                            expected = PUBLIC_FIXTURE_FILE_HASHES.get(relative)
                            if (desc == "Raw private key block" and expected is not None
                                    and hashlib.sha256(raw).hexdigest() == expected):
                                public_fixtures += 1
                                log_pass(f"Reviewed public fixture: {relative} (SHA-256 {expected})")
                                continue
                            if (desc == "Raw private key block" and fname.endswith(".py")
                                    and text.encode("utf-8") == raw):
                                detector_spans = _key_detector_assertion_spans(text, pattern)
                                if all(match.span() in detector_spans for match in matches):
                                    detector_literals += len(matches)
                                    log_pass(f"Detector header literals in negative assertions: {relative} ({len(matches)})")
                                    continue
                            log_fail(f"Violation in {fpath.relative_to(WORKSPACE)}: {desc}")
                            all_ok = False
                except Exception as e:
                    log_fail(f"Could not scan {fpath.relative_to(WORKSPACE)}: {type(e).__name__}")
                    all_ok = False

    if all_ok:
        log_pass(f"Secret/telemetry pattern checks passed across {checked_files} files; {public_fixtures} exact reviewed public fixtures; {detector_literals} detector header literals")
    return all_ok

def main():
    print("======================================================================")
    print("      K-ARGUS CANONICAL REPOSITORY VERIFICATION SUITE (v2.2.0)         ")
    print("======================================================================")
    
    stages = [
        verify_blueprint_docs(),
        verify_foundation_docs(),
        verify_decision_register(),
        verify_roadmap_structure(),
        verify_core_problems_and_invariants(),
        run_test_suites(),
        verify_scaffolded_architecture_and_contracts(),
        verify_confidentiality_and_quarantine(),
    ]
    
    print("\n======================================================================")
    if all(stages):
        print("  \033[32m✔ REPOSITORY SOURCE CHECKS AND SELECTED PYTHON SUITES PASSED\033[0m")
        print("  NOT RUN here: Cargo/Clippy, CTest/sanitizers, Linux BPF build/load/attach, effects/recovery, performance.")
        print("  Matched identifiers and file presence are not formal invariant or runtime proofs.")
        print("======================================================================")
        sys.exit(0)
    else:
        print("  \033[31m✖ VERIFICATION FAILED: Please fix identified issues before promotion.\033[0m")
        print("======================================================================")
        sys.exit(1)

if __name__ == "__main__":
    main()
