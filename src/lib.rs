//! `ironclad-doctor` — zero-dependency deterministic system diagnostician,
//! causal problem solver, and situational optimizer for IRONCLAD-01.

pub mod advisor;
pub mod engine;
pub mod exec;
pub mod model;
pub mod probes;
pub mod safety;
pub mod ui;

pub use exec::{
    CmdOutput, CommandRunner, ExecError, MockRunner, RealRunner, RecordedCall, run_argv,
};
pub use model::{
    Baseline, DiagnosisReport, Domain, DriftItem, Finding, FixAttempt, FixOutcome, FixSummary,
    HardwareFacts, HistoryEntry, InterfaceKind, InterfaceSummary, JsonError, JsonValue,
    KernelErrorEvent, MeshCandidate, MountUsage, NetFacts, OfflineFacts, Optimization,
    ProcessInfo, RoutePlan, SafetyTier, SerialDevice, SerialFacts, Severity, Situation, Snapshot,
    StorageFacts, Strategy, SystemFacts, ThermalLockStatus, ThermalZone, ToJson, parse_json,
};
pub use safety::{
    ExecutionPolicy, LockAudit, PROTECTED_POWER_PATHS, PROTECTED_THERMAL_UNITS, SafetyError,
    authorize_execution, is_read_only_lock_check, lock_audit_summary, validate_command,
    validate_command_str, validate_revert_command, validate_strategy,
};
