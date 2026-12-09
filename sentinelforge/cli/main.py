"""SentinelForge AI command-line interface.

Provides a lightweight CLI for ingesting logs, running detection rules,
and evaluating detection quality. Reuses existing ingestion, detection,
and storage services — no business logic is duplicated.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from sentinelforge.config import settings
from sentinelforge.correlation.engine import CorrelationEngine
from sentinelforge.datasets.evaluation import evaluate_detections
from sentinelforge.detection.base import (
    RuleRegistry,
)
from sentinelforge.detection.automated_discovery_burst import (
    CATALOG_ENTRY as AUTOMATED_DISCOVERY_BURST_CATALOG_ENTRY,
)
from sentinelforge.detection.automated_discovery_burst import (
    AutomatedDiscoveryBurstRule,
)
from sentinelforge.detection.beacon import (
    CATALOG_ENTRY as BEACON_CATALOG_ENTRY,
)
from sentinelforge.detection.beacon import (
    C2BeaconRule,
)
from sentinelforge.detection.disable_defender import (
    CATALOG_ENTRY as DISABLE_DEFENDER_CATALOG_ENTRY,
)
from sentinelforge.detection.disable_defender import DisableDefenderRule
from sentinelforge.detection.event_log_clearing import (
    CATALOG_ENTRY as EVENT_LOG_CLEARING_CATALOG_ENTRY,
)
from sentinelforge.detection.event_log_clearing import EventLogClearingRule
from sentinelforge.detection.failed_logins import (
    CATALOG_ENTRY as FAILED_LOGIN_BURST_CATALOG_ENTRY,
)
from sentinelforge.detection.failed_logins import (
    FailedLoginBurstRule,
)
from sentinelforge.detection.local_account_creation import (
    CATALOG_ENTRY as LOCAL_ACCOUNT_CREATION_CATALOG_ENTRY,
)
from sentinelforge.detection.local_account_creation import LocalAccountCreationRule
from sentinelforge.detection.lolbin_proxy_execution import (
    CATALOG_ENTRY as LOLBIN_PROXY_EXECUTION_CATALOG_ENTRY,
)
from sentinelforge.detection.lolbin_proxy_execution import LolbinProxyExecutionRule
from sentinelforge.detection.password_spray import (
    CATALOG_ENTRY as PASSWORD_SPRAY_CATALOG_ENTRY,
)
from sentinelforge.detection.password_spray import (
    PasswordSprayRule,
)
from sentinelforge.detection.powershell import (
    CATALOG_ENTRY as SUSPICIOUS_POWERSHELL_CATALOG_ENTRY,
)
from sentinelforge.detection.powershell import (
    SuspiciousPowerShellRule,
)
from sentinelforge.detection.processtree import (
    CATALOG_ENTRY as SUSPICIOUS_PROCESSTREE_CATALOG_ENTRY,
)
from sentinelforge.detection.processtree import (
    SuspiciousProcessTreeRule,
)
from sentinelforge.detection.scheduled_task import (
    CATALOG_ENTRY as SCHEDULED_TASK_CATALOG_ENTRY,
)
from sentinelforge.detection.scheduled_task import ScheduledTaskRule
from sentinelforge.detection.sigma_export import export_all, write_sigma_files
from sentinelforge.detection.windows_command_shell import (
    CATALOG_ENTRY as WINDOWS_COMMAND_SHELL_CATALOG_ENTRY,
)
from sentinelforge.detection.windows_command_shell import WindowsCommandShellRule
from sentinelforge.ingestion.normalizer import normalize
from sentinelforge.ingestion.reader import LogParseError, reader_for
from sentinelforge.storage.database import Database
from sentinelforge.storage.repositories import (
    DetectionRepository,
    DuplicateIdCollisionError,
    EventRepository,
    IncidentRepository,
    IOCRepository,
)

EXIT_OK = 0
EXIT_ERROR = 1


def _build_registry() -> RuleRegistry:
    """Build and register all detection rules and their catalog entries."""
    registry = RuleRegistry()
    registry.register(AutomatedDiscoveryBurstRule())
    registry.register(FailedLoginBurstRule())
    registry.register(PasswordSprayRule())
    registry.register(SuspiciousPowerShellRule())
    registry.register(SuspiciousProcessTreeRule())
    registry.register(WindowsCommandShellRule())
    registry.register(C2BeaconRule())
    registry.register(ScheduledTaskRule())
    registry.register(LocalAccountCreationRule())
    registry.register(EventLogClearingRule())
    registry.register(DisableDefenderRule())
    registry.register(LolbinProxyExecutionRule())
    registry.register_catalog_entry(AUTOMATED_DISCOVERY_BURST_CATALOG_ENTRY)
    registry.register_catalog_entry(FAILED_LOGIN_BURST_CATALOG_ENTRY)
    registry.register_catalog_entry(PASSWORD_SPRAY_CATALOG_ENTRY)
    registry.register_catalog_entry(SUSPICIOUS_POWERSHELL_CATALOG_ENTRY)
    registry.register_catalog_entry(SUSPICIOUS_PROCESSTREE_CATALOG_ENTRY)
    registry.register_catalog_entry(WINDOWS_COMMAND_SHELL_CATALOG_ENTRY)
    registry.register_catalog_entry(BEACON_CATALOG_ENTRY)
    registry.register_catalog_entry(SCHEDULED_TASK_CATALOG_ENTRY)
    registry.register_catalog_entry(LOCAL_ACCOUNT_CREATION_CATALOG_ENTRY)
    registry.register_catalog_entry(EVENT_LOG_CLEARING_CATALOG_ENTRY)
    registry.register_catalog_entry(DISABLE_DEFENDER_CATALOG_ENTRY)
    registry.register_catalog_entry(LOLBIN_PROXY_EXECUTION_CATALOG_ENTRY)
    return registry


def _list_rules(registry: RuleRegistry) -> int:
    """Print the detection catalog as a table and return success."""
    catalog = registry.catalog
    report = catalog.validation_report()
    print("Detection catalog")
    print("=================")
    print(f"Total entries: {report['total_entries']}")
    print(f"All valid: {report['all_valid']}")
    print()
    header = (
        f"{'RULE ID':<46} {'NAME':<28} {'SEVERITY':<10} {'TECHNIQUE':<14} {'STATUS'}"
    )
    print(header)
    print("-" * len(header))
    for entry in catalog.entries():
        print(
            f"{entry.rule_id:<46} {entry.name:<28} "
            f"{entry.severity.value:<10} "
            f"{entry.attack_technique or '-':<14} "
            f"{entry.validation_status}/{entry.execution_status}"
        )
    if report["errors"]:
        print()
        print("Validation errors:")
        for rule_id, errors in report["errors"].items():
            for err in errors:
                print(f"  {rule_id}: {err}")
    return EXIT_OK


def _source_from_reader(reader: Any) -> str:
    """Map a reader instance to its source name for normalization.

    The reader is selected by content sniffing in reader_for(), so this
    mapping reflects the actual format detected, not the file extension.
    This ensures Sysmon-formatted content is normalized using Sysmon field
    mapping regardless of file extension.
    """
    from sentinelforge.ingestion.reader import (
        JSONLReader,
        JSONReader,
        SysmonReader,
    )

    if isinstance(reader, SysmonReader):
        return "sysmon"
    if isinstance(reader, JSONLReader):
        return "jsonl"
    if isinstance(reader, JSONReader):
        return "json"
    return "json"


# ---------------------------------------------------------------------------
# ingest command
# ---------------------------------------------------------------------------


def cmd_ingest(args: argparse.Namespace) -> int:
    """Ingest log files into the SQLite database.

    Reads one or more log files (JSON, JSONL, or Sysmon-converted JSON),
    normalizes each event, and stores immutable records in SQLite.
    """
    input_paths = [Path(p) for p in args.input]
    db = Database(args.db_path)

    try:
        db.initialize()
    except Exception as exc:  # noqa: BLE001 - intentional broad catch for CLI error reporting
        print(f"ERROR: Failed to initialize database: {exc}", file=sys.stderr)
        return EXIT_ERROR

    event_repo = EventRepository(db)
    total_normalized = 0
    total_stored = 0
    total_skipped = 0
    total_rejected = 0
    errors: list[str] = []

    for input_path in input_paths:
        if not input_path.exists():
            errors.append(f"Input file not found: {input_path}")
            continue

        try:
            reader = reader_for(input_path)
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"Cannot open {input_path}: {exc}")
            continue

        # Determine source from the reader type (content sniffed), not the
        # file extension. This ensures Sysmon-formatted content is
        # normalized using Sysmon field mapping regardless of extension.
        source = _source_from_reader(reader)

        # Per-file record counter for stable, collision-free event id
        # generation. Position is sequential within this file; combined
        # with source_file and content hash it guarantees that identical
        # records at different positions or in different files receive
        # distinct ids.
        position = 0

        try:
            for raw in reader.read(input_path):
                position += 1
                total_normalized += 1
                try:
                    event = normalize(
                        raw,
                        source=source,
                        source_file=str(input_path),
                        position=position,
                    )
                    try:
                        event_repo.insert_event(event)
                        total_stored += 1
                    except DuplicateIdCollisionError:
                        # Idempotent re-ingest of same content — skip silently.
                        total_skipped += 1
                except ValueError as exc:
                    errors.append(f"Normalization error in {input_path}: {exc}")
            # Report rejected (non-dict) records from this reader.
            rejected = len(reader.skipped_records)
            total_rejected += rejected
            if rejected:
                for line_no, content, reason in reader.skipped_records:
                    print(
                        f"  Rejected record in {input_path} line {line_no}: "
                        f"{reason} ({content})"
                    )
        except LogParseError as exc:
            errors.append(f"Parse error in {input_path} line {exc.line_number}: {exc}")
        except OSError as exc:
            errors.append(f"Read error in {input_path}: {exc}")

    print("Ingestion complete.")
    print(f"  Files processed: {len(input_paths)}")
    print(f"  Events normalized: {total_normalized}")
    print(f"  Events stored: {total_stored}")
    print(f"  Duplicates skipped: {total_skipped}")
    print(f"  Records rejected: {total_rejected}")
    if errors:
        print(f"  Errors: {len(errors)}")
        for err in errors[:10]:
            print(f"    - {err}")
        if len(errors) > 10:
            print(f"    ... and {len(errors) - 10} more")
        return EXIT_ERROR
    return EXIT_OK


# ---------------------------------------------------------------------------
# detect command
# ---------------------------------------------------------------------------


def cmd_detect(args: argparse.Namespace) -> int:
    """Run detection rules on stored events and optionally write results."""
    if args.list_rules:
        return _list_rules(_build_registry())
    db = Database(args.db_path)

    try:
        version = db.schema_version()
        if version is None:
            print(
                "ERROR: Database not initialized. Run 'ingest' first.", file=sys.stderr
            )
            return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - intentional broad catch for CLI error reporting
        print(f"ERROR: Cannot read database schema: {exc}", file=sys.stderr)
        return EXIT_ERROR

    event_repo = EventRepository(db)
    detection_repo = DetectionRepository(db)

    # Safety guard: refuse to load all events when the database exceeds the
    # configured maximum. Unbounded fetchall() can exhaust memory on large
    # datasets; we never silently truncate.
    event_count = event_repo.count_events()
    if event_count > settings.max_detection_events:
        print(
            "ERROR: Database contains "
            f"{event_count} events, exceeding the configured maximum of "
            f"{settings.max_detection_events} for detection. "
            f"Increase SENTINELFORGE_MAX_DETECTION_EVENTS or reduce the "
            f"dataset before running detection.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load ALL events from the database (no arbitrary limit).
    # If the dataset is very large, this may use significant memory,
    # but processing all events is required for correct detection.
    events = event_repo.get_events(limit=None)
    if not events:
        print("No events found in database. Run 'ingest' first.")
        return EXIT_OK

    total_events = len(events)
    registry = _build_registry()
    results = registry.evaluate_all(events)

    # Persist detections and evidence.
    total_stored = 0
    for result in results:
        try:
            detection_repo.insert_detection(result)
            total_stored += 1
        except DuplicateIdCollisionError:
            # Idempotent re-detection — skip.
            pass

    # Print summary.
    print("Detection complete.")
    print(f"  Events evaluated: {total_events}")
    print(f"  Detection alerts: {len(results)}")
    print(f"  Alerts stored: {total_stored}")

    # Per-rule breakdown.
    rule_counts: dict[str, int] = {}
    for r in results:
        rule_counts[r.rule_id] = rule_counts.get(r.rule_id, 0) + 1
    if rule_counts:
        print("  Alerts by rule:")
        for rule_id, count in sorted(rule_counts.items()):
            print(f"    - {rule_id}: {count}")

    # Correlation: raise incidents from multi-tactic alert clusters.
    incident_repo = IncidentRepository(db)
    engine = CorrelationEngine()
    incidents = engine.correlate(results)
    total_incidents_stored = 0
    for inc in incidents:
        try:
            incident_repo.insert_incident(inc)
            for detection_id in inc.related_alert_ids:
                incident_repo.link_alert(inc.incident_id, detection_id)
            total_incidents_stored += 1
        except DuplicateIdCollisionError:
            # Idempotent re-correlation — skip.
            pass
    if incidents:
        print(f"  Correlated incidents: {len(incidents)}")
        for inc in incidents:
            print(
                f"    - {inc.incident_id}: {inc.title} "
                f"({inc.related_alert_count} alerts, {inc.related_event_count} events)"
            )

    # Optional structured output.
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_data = []
        for r in results:
            output_data.append(
                {
                    "rule_id": r.rule_id,
                    "rule_name": r.rule_name,
                    "severity": r.severity.value,
                    "description": r.description,
                    "detection_id": r.detection_id,
                    "triggered_at": r.triggered_at,
                    "metadata": r.metadata,
                    "evidence_count": len(r.evidence),
                    "evidence": [
                        {
                            "event_id": ev.event_id,
                            "timestamp": ev.timestamp,
                            "source": ev.source,
                            "event_type": ev.event_type,
                            "user": ev.user,
                            "host": ev.host,
                            "source_address": ev.source_address,
                            "raw": ev.raw,
                        }
                        for ev in r.evidence
                    ],
                }
            )
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(output_data, fh, indent=2)
        print(f"  Results written to: {output_path}")

    return EXIT_OK


def cmd_incidents(args: argparse.Namespace) -> int:
    """List and inspect correlated incidents."""
    db = Database(args.db_path)

    try:
        db.initialize()
    except Exception as exc:  # noqa: BLE001 - intentional broad catch for CLI error reporting
        print(f"ERROR: Failed to initialize database: {exc}", file=sys.stderr)
        return EXIT_ERROR

    repo = IncidentRepository(db)

    if args.show:
        incident = repo.get_incident(args.show)
        if incident is None:
            print(f"Incident {args.show} not found.")
            return EXIT_ERROR
        print(f"Incident {incident.incident_id}")
        print(f"  Title: {incident.title}")
        print(f"  Severity: {incident.severity}  Status: {incident.status}")
        print(f"  Rationale: {incident.correlation_rationale}")
        print(f"  Hosts: {', '.join(incident.hosts) or '-'}")
        print(f"  Users: {', '.join(incident.users) or '-'}")
        print(f"  Source addresses: {', '.join(incident.source_addresses) or '-'}")
        print(f"  First seen: {incident.first_seen}  Last seen: {incident.last_seen}")
        print(
            f"  Alerts: {incident.related_alert_count}  Events: {incident.related_event_count}"
        )
        print(f"  Evidence complete: {incident.evidence_complete}")
        print(f"  Created: {incident.created_at}  Updated: {incident.updated_at}")
        return EXIT_OK

    incidents = repo.list_incidents(
        limit=args.limit, status=args.status, severity=args.severity
    )
    if not incidents:
        print("No incidents.")
        return EXIT_OK
    header = (
        f"{'INCIDENT ID':<22} {'SEVERITY':<9} {'STATUS':<10} "
        f"{'ALERTS':<7} {'EVENTS':<7} {'TITLE'}"
    )
    print(header)
    print("-" * len(header))
    for inc in incidents:
        print(
            f"{inc.incident_id:<22} {inc.severity:<9} {inc.status:<10} "
            f"{inc.related_alert_count:<7} {inc.related_event_count:<7} {inc.title}"
        )
    return EXIT_OK


def cmd_ioc(args: argparse.Namespace) -> int:
    """IOC inventory and retrospective hunting commands."""
    from sentinelforge.storage.schema import IOC
    from sentinelforge.threat_intel.imports import (
        MAX_IMPORT_FILE_BYTES,
        ImportResult,
        import_iocs,
    )
    from sentinelforge.threat_intel.retro_hunt import RetroHuntResult, run_retro_hunt

    db_path = getattr(args, "db_path", None) or settings.db_path

    # --- validate-only path: no database initialization ---
    if args.ioc_command == "validate":
        try:
            with open(args.file, "rb") as fh:
                file_bytes = fh.read(MAX_IMPORT_FILE_BYTES + 1)
        except OSError as exc:
            print(f"ERROR: Cannot read file: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if len(file_bytes) > MAX_IMPORT_FILE_BYTES:
            print(
                f"ERROR: Import file too large (max {MAX_IMPORT_FILE_BYTES} bytes)",
                file=sys.stderr,
            )
            return EXIT_ERROR
        validate_result: ImportResult = import_iocs(
            file_bytes,
            args.source or "validate",
            source_reference=args.source_reference,
        )
        print(
            f"Would import: {len(validate_result.imported)}  "
            f"Would reject: {len(validate_result.rejected)}"
        )
        for r in validate_result.rejected:
            print(f"  [line {r.line_number}] {r.reason}: {r.raw[:80]}")
        return EXIT_OK

    # All other commands require a database.
    db = Database(db_path)
    try:
        db.initialize()
    except Exception as exc:  # noqa: BLE001 - intentional broad catch for CLI error reporting
        print(f"ERROR: Failed to initialize database: {exc}", file=sys.stderr)
        return EXIT_ERROR

    repo = IOCRepository(db)

    if args.ioc_command == "list":
        iocs = repo.list_iocs(limit=args.limit, offset=args.offset)
        if not iocs:
            print("No IOCs.")
            return EXIT_OK
        header = (
            f"{'INDICATOR ID':<20} {'TYPE':<8} {'VALUE':<40} "
            f"{'SOURCE':<20} {'CONFIDENCE':<11} {'STATUS'}"
        )
        print(header)
        print("-" * len(header))
        for indicator in iocs:
            conf = (
                str(indicator.confidence) if indicator.confidence is not None else "-"
            )
            print(
                f"{indicator.indicator_id:<20} {indicator.indicator_type:<8} "
                f"{indicator.indicator_value:<40} {indicator.source_name:<20} "
                f"{conf:<11} {indicator.validation_status}"
            )
        return EXIT_OK

    if args.ioc_command == "inspect":
        try:
            ioc: IOC | None = repo.get_ioc(args.indicator_id)
        except sqlite3.Error as exc:  # report DB read failures accurately
            print(
                f"ERROR: Failed to read IOC {args.indicator_id}: {exc}",
                file=sys.stderr,
            )
            return EXIT_ERROR
        if ioc is None:
            print(f"IOC {args.indicator_id} not found.")
            return EXIT_ERROR
        print(f"Indicator ID: {ioc.indicator_id}")
        print(f"Value: {ioc.indicator_value}")
        print(f"Type: {ioc.indicator_type}")
        print(f"Source: {ioc.source_name}")
        if ioc.source_reference:
            print(f"Source reference: {ioc.source_reference}")
        print(f"Confidence: {ioc.confidence if ioc.confidence is not None else '-'}")
        print(f"First seen: {ioc.first_seen or '-'}")
        print(f"Last seen: {ioc.last_seen or '-'}")
        print(f"Expiration: {ioc.expiration or '-'}")
        print(f"Imported at: {ioc.imported_at or '-'}")
        print(f"Context: {ioc.context or '-'}")
        print(f"Provenance: {ioc.provenance or '-'}")
        print(f"Validation status: {ioc.validation_status}")
        matches = repo.get_ioc_matches(ioc.indicator_id)
        print(f"Historical matches: {len(matches)}")
        return EXIT_OK

    if args.ioc_command == "import":
        try:
            with open(args.file, "rb") as fh:
                file_bytes = fh.read(MAX_IMPORT_FILE_BYTES + 1)
        except OSError as exc:
            print(f"ERROR: Cannot read file: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if len(file_bytes) > MAX_IMPORT_FILE_BYTES:
            print(
                f"ERROR: Import file too large (max {MAX_IMPORT_FILE_BYTES} bytes)",
                file=sys.stderr,
            )
            return EXIT_ERROR
        try:
            import_result: ImportResult = import_iocs(
                file_bytes,
                args.source,
                source_reference=args.source_reference,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_ERROR

        newly_stored = 0
        already_present = 0
        conflicting = 0
        interrupted = False
        failed_ioc_id: str | None = None
        for imported_ioc in import_result.imported:
            try:
                existing = repo.get_ioc(imported_ioc.indicator_id)
            except sqlite3.Error as exc:  # report DB read failures accurately
                interrupted = True
                failed_ioc_id = imported_ioc.indicator_id
                print(
                    f"ERROR: Failed to read IOC {imported_ioc.indicator_id}: {exc}",
                    file=sys.stderr,
                )
                break
            if existing is not None:
                if (
                    existing.indicator_value == imported_ioc.indicator_value
                    and existing.indicator_type == imported_ioc.indicator_type
                    and existing.source_name == imported_ioc.source_name
                    and existing.confidence == imported_ioc.confidence
                    and existing.validation_status == imported_ioc.validation_status
                ):
                    already_present += 1
                else:
                    conflicting += 1
                continue
            try:
                repo.insert_ioc(IOC(**asdict(imported_ioc)))
                newly_stored += 1
            except DuplicateIdCollisionError:
                conflicting += 1
            except sqlite3.Error as exc:  # report DB failures accurately
                interrupted = True
                failed_ioc_id = imported_ioc.indicator_id
                print(
                    f"ERROR: Failed to persist IOC {imported_ioc.indicator_id}: {exc}",
                    file=sys.stderr,
                )
                break

        print(
            f"Stored: {newly_stored}  Already present: {already_present}  "
            f"Conflicting: {conflicting}  Rejected: {len(import_result.rejected)}"
        )
        if interrupted:
            print(
                f"Import interrupted at IOC {failed_ioc_id}; "
                "partial results reported above.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        for r in import_result.rejected:
            print(f"  [line {r.line_number}] {r.reason}: {r.raw[:80]}")
        return EXIT_OK

    if args.ioc_command == "search":
        # Retro-hunt: search existing events for the IOC's matches.
        event_repo = EventRepository(db)
        events = [
            {
                "event_id": e.event_id,
                "timestamp": e.timestamp,
                "auth_source_address": (
                    e.authentication.source_address if e.authentication else None
                ),
                "network_remote_address": (
                    e.network.remote_address if e.network else None
                ),
                "network_local_address": (
                    e.network.local_address if e.network else None
                ),
                "process_hash_sha256": (e.process.hash_sha256 if e.process else None),
                "raw": json.dumps(e.raw),
            }
            for e in event_repo.get_events(limit=None)
        ]
        try:
            ioc_record: IOC | None = repo.get_ioc(args.indicator_id)
        except sqlite3.Error as exc:  # report DB read failures accurately
            print(
                f"ERROR: Failed to read IOC {args.indicator_id}: {exc}",
                file=sys.stderr,
            )
            return EXIT_ERROR
        if ioc_record is None:
            print(f"IOC {args.indicator_id} not found.")
            return EXIT_ERROR
        try:
            hunt_result: RetroHuntResult = run_retro_hunt(
                db,
                args.indicator_id,
                events,
                search_timestamp=args.search_timestamp,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Retro-hunt: {hunt_result.hunt.hunt_id}")
        print(f"Scope: {hunt_result.hunt.search_scope}")
        print(f"Events searched: {hunt_result.hunt.total_events_searched}")
        print(f"Matches: {hunt_result.hunt.match_count}")
        for m in hunt_result.matches:
            print(
                f"  {m.match_type} "
                f"event={m.event_id} field={m.matched_field} value={m.matched_value}"
            )
        return EXIT_OK

    if args.ioc_command == "provenance":
        try:
            ioc = repo.get_ioc(args.indicator_id)
        except sqlite3.Error as exc:  # report DB read failures accurately
            print(
                f"ERROR: Failed to read IOC {args.indicator_id}: {exc}",
                file=sys.stderr,
            )
            return EXIT_ERROR
        if ioc is None:
            print(f"IOC {args.indicator_id} not found.")
            return EXIT_ERROR
        print(f"Indicator ID: {ioc.indicator_id}")
        print(f"Value: {ioc.indicator_value} ({ioc.indicator_type})")
        print(f"Source: {ioc.source_name}")
        print(f"Source reference: {ioc.source_reference or '-'}")
        print(f"Provenance: {ioc.provenance or '-'}")
        print(f"Imported at: {ioc.imported_at or '-'}")
        print(f"Validation status: {ioc.validation_status}")
        return EXIT_OK

    print(f"Unknown IOC command: {args.ioc_command}", file=sys.stderr)
    return EXIT_ERROR


# ---------------------------------------------------------------------------
# evaluate command
# ---------------------------------------------------------------------------


def cmd_evaluate(args: argparse.Namespace) -> int:
    """Run detection quality evaluation.

    Without --input, runs the built-in independent evaluation
    (evaluate_independent.py logic) against generated synthetic data.
    With --input, evaluates detection results stored in the database
    against a ground-truth JSON file.
    """
    if args.input:
        return _evaluate_from_db(args)
    return _evaluate_builtin(output_path=args.output)


def _evaluate_builtin(output_path: str | None = None) -> int:
    """Run the built-in independent evaluation (packaged evaluator)."""
    import contextlib
    import io
    import sys

    from sentinelforge.datasets.independent_evaluation import main

    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        try:
            main()
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_ERROR

    output_text = captured.getvalue()
    sys.stdout.write(output_text)

    if output_path:
        output_path_obj = Path(output_path)
        output_path_obj.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path_obj, "w", encoding="utf-8") as fh:
            fh.write(output_text)
        print(f"  Report written to: {output_path_obj}")

    return EXIT_OK


def _evaluate_from_db(args: argparse.Namespace) -> int:
    """Evaluate stored detections against a ground-truth file.

    Uses the canonical evaluation implementation from
    sentinelforge.datasets.evaluation to compute alert-level and
    event-level metrics separately, avoiding mixed-population F1 scores.
    """
    db = Database(args.db_path)
    detection_repo = DetectionRepository(db)

    # Load ground truth.
    gt_path = Path(args.input)
    if not gt_path.exists():
        print(f"ERROR: Ground truth file not found: {gt_path}", file=sys.stderr)
        return EXIT_ERROR

    try:
        with open(gt_path, "r", encoding="utf-8") as fh:
            ground_truth = json.load(fh)
    except json.JSONDecodeError as exc:
        print(
            f"ERROR: Invalid JSON in ground truth file {gt_path}: {exc}",
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load ALL stored detections (no arbitrary limit).
    # Safety guard: refuse when the detection count exceeds the configured
    # maximum to avoid unbounded memory consumption.
    detection_count = detection_repo.count_detections()
    if detection_count > settings.max_detection_events:
        print(
            "ERROR: Database contains "
            f"{detection_count} detections, exceeding the configured maximum of "
            f"{settings.max_detection_events} for evaluation. "
            f"Increase SENTINELFORGE_MAX_DETECTION_EVENTS or reduce the "
            f"dataset before running evaluation.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    detections = detection_repo.get_detections(limit=None)
    total_detections = len(detections)
    if total_detections == 0:
        print("No detections found in database. Run 'detect' first.")
        return EXIT_OK

    # Run canonical evaluation: alert-level and event-level metrics computed
    # separately, with F1 marked valid only when unit and population match.
    results = evaluate_detections(
        dataset_id=gt_path.stem,
        detection_results=detections,
        event_ground_truth=ground_truth,
    )

    print("Evaluation complete.")
    print(f"  Dataset: {results.dataset_id}")
    print(f"  Total ground truth events: {results.total_events}")
    print(f"    Suspicious: {results.suspicious_events}")
    print(f"    Benign: {results.benign_events}")
    print(f"    Unlabeled: {results.unlabeled_events}")
    print(f"  Detection alerts loaded: {total_detections}")
    print()
    print("  Alert-level evaluation:")
    al = results.alert_level
    print(f"    Total alerts: {al.total_alerts}")
    print(f"    True positives: {al.true_positive_alerts}")
    print(f"    False positives: {al.false_positive_alerts}")
    print(f"    Attribution errors: {al.attribution_error_alerts}")
    print(f"    Unassessed: {al.unassessed_alerts}")
    print(f"    Assessed: {al.assessed_alerts}")
    print(f"    Precision: {al.precision:.4f}")
    print(f"    Assessment coverage: {al.assessment_coverage:.4f}")
    print()
    print("  Event-level evaluation:")
    el = results.event_level
    print(f"    Total suspicious: {el.total_suspicious_events}")
    print(f"    Detected: {el.detected_suspicious_events}")
    print(f"    Undetected: {el.undetected_suspicious_events}")
    print(f"    Recall: {el.recall:.4f}")
    print()
    print("  F1 scores:")
    fa = results.f1_alert
    fe = results.f1_event
    print(
        f"    Alert-level:  valid={fa.valid}, precision={fa.precision}, "
        f"recall={fa.recall}, f1={fa.f1_score} ({fa.formula})"
    )
    print(
        f"    Event-level:  valid={fe.valid}, precision={fe.precision}, "
        f"recall={fe.recall}, f1={fe.f1_score} ({fe.formula})"
    )

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        results.write_json(output_path)
        print(f"  Report written to: {output_path}")

    return EXIT_OK


# ---------------------------------------------------------------------------
# dashboard command
# ---------------------------------------------------------------------------


def cmd_dashboard(args):
    from sentinelforge.dashboard.server import run

    db_path = getattr(args, "db_path", None) or settings.db_path
    run(host=args.host, port=args.port, db_path=db_path)
    return 0


# ---------------------------------------------------------------------------
# rules export-sigma command
# ---------------------------------------------------------------------------


def cmd_rules_export_sigma(args: argparse.Namespace) -> int:
    """Export detection rules to Sigma YAML files.

    Only rules that can be faithfully expressed in Sigma are exported. Rules
    that depend on correlation or threshold logic (e.g. C2 beaconing) are
    listed as "not exportable" with a reason.
    """
    registry = _build_registry()
    result = export_all(registry)

    output_dir = args.output or "sigma_export"
    written = write_sigma_files(result, output_dir)

    print("Sigma export complete.")
    print(f"  Output directory: {output_dir}")
    print(f"  Rules exported: {len(result.exported)}")
    for export in result.exported:
        print(
            f"    - {export.rule_id} ({export.rule_name}) -> sigma_{export.rule_id.rsplit('.', 1)[-1]}.yml"
        )
    if result.not_exportable:
        print(f"  Rules not exported: {len(result.not_exportable)}")
        for rule_id, reason in result.not_exportable:
            print(f"    - {rule_id}: {reason}")
    if written:
        print(f"  Files written: {len(written)}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelforge",
        description="SentinelForge AI — SOC log analysis and detection CLI.",
    )
    parser.add_argument(
        "--db-path",
        default=settings.db_path,
        help=f"SQLite database path (default: {settings.db_path})",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ingest
    p_ingest = subparsers.add_parser(
        "ingest", help="Ingest log files into the database"
    )
    p_ingest.add_argument(
        "input",
        nargs="+",
        help="One or more log file paths (JSON, JSONL, or Sysmon-converted JSON)",
    )
    p_ingest.set_defaults(func=cmd_ingest)

    # detect
    p_detect = subparsers.add_parser(
        "detect", help="Run detection rules on stored events"
    )
    p_detect.add_argument(
        "--output",
        help="Write detection results to a JSON file",
    )
    p_detect.add_argument(
        "--list-rules",
        action="store_true",
        help="List registered detection rules with catalog metadata and exit",
    )
    p_detect.set_defaults(func=cmd_detect)

    # incidents
    p_inc = subparsers.add_parser(
        "incidents", help="List and inspect correlated incidents"
    )
    p_inc.add_argument(
        "--show",
        metavar="INCIDENT_ID",
        help="Show details for a single incident",
    )
    p_inc.add_argument(
        "--status",
        help="Filter listed incidents by status (default: all)",
    )
    p_inc.add_argument(
        "--severity",
        help="Filter listed incidents by severity (default: all)",
    )
    p_inc.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum incidents to list (default: 50)",
    )
    p_inc.set_defaults(func=cmd_incidents)

    # ioc / threat intelligence (local, read-only for the MCP server)
    p_ioc = subparsers.add_parser(
        "ioc", help="IOC inventory and retrospective hunting (local only)"
    )
    ioc_sub = p_ioc.add_subparsers(dest="ioc_command", required=True)

    p_ioc_list = ioc_sub.add_parser("list", help="List stored indicators")
    p_ioc_list.add_argument(
        "--limit", type=int, default=50, help="Maximum indicators to list (default: 50)"
    )
    p_ioc_list.add_argument(
        "--offset", type=int, default=0, help="Offset for pagination (default: 0)"
    )
    p_ioc_list.set_defaults(func=cmd_ioc)

    p_ioc_inspect = ioc_sub.add_parser(
        "inspect", help="Show details for a single indicator"
    )
    p_ioc_inspect.add_argument("indicator_id", help="Indicator ID")
    p_ioc_inspect.set_defaults(func=cmd_ioc)

    p_ioc_import = ioc_sub.add_parser(
        "import", help="Import indicators from a local CSV/JSON file"
    )
    p_ioc_import.add_argument("file", help="Path to CSV/JSON import file")
    p_ioc_import.add_argument(
        "--source", required=True, help="Source name (provenance)"
    )
    p_ioc_import.add_argument("--source-reference", help="Source reference")
    p_ioc_import.set_defaults(func=cmd_ioc)

    p_ioc_validate = ioc_sub.add_parser(
        "validate", help="Validate an import without storing"
    )
    p_ioc_validate.add_argument("file", help="Path to CSV/JSON import file")
    p_ioc_validate.add_argument(
        "--source", default="validate", help="Source name (default: validate)"
    )
    p_ioc_validate.add_argument("--source-reference", help="Source reference")
    p_ioc_validate.set_defaults(func=cmd_ioc)

    p_ioc_search = ioc_sub.add_parser(
        "search", help="Run a retrospective hunt for an indicator"
    )
    p_ioc_search.add_argument("indicator_id", help="Indicator ID to hunt for")
    p_ioc_search.add_argument(
        "--search-timestamp",
        help="Fixed search timestamp (for reproducible tests)",
    )
    p_ioc_search.set_defaults(func=cmd_ioc)

    p_ioc_provenance = ioc_sub.add_parser(
        "provenance", help="Show indicator provenance"
    )
    p_ioc_provenance.add_argument("indicator_id", help="Indicator ID")
    p_ioc_provenance.set_defaults(func=cmd_ioc)

    # evaluate
    p_eval = subparsers.add_parser("evaluate", help="Evaluate detection quality")
    p_eval.add_argument(
        "--input",
        help="Ground truth JSON file for database-backed evaluation",
    )
    p_eval.add_argument(
        "--output",
        help="Write evaluation report to a JSON file",
    )
    p_eval.set_defaults(func=cmd_evaluate)

    # dashboard
    p_dash = subparsers.add_parser(
        "dashboard", help="Run the local SOC dashboard (localhost only)"
    )
    p_dash.add_argument("--host", default="127.0.0.1", help="Host (default: 127.0.0.1)")
    p_dash.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    p_dash.add_argument(
        "--db-path", default=None, help="SQLite DB path (default: from settings)"
    )
    p_dash.set_defaults(func=cmd_dashboard)

    # rules
    p_rules = subparsers.add_parser("rules", help="Detection rule utilities")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)

    p_rules_sigma = rules_sub.add_parser(
        "export-sigma", help="Export detection rules to Sigma YAML files"
    )
    p_rules_sigma.add_argument(
        "--rule",
        help="Export only the rule with this rule_id (default: all exportable rules)",
    )
    p_rules_sigma.add_argument(
        "--output",
        default="sigma_export",
        help="Output directory for Sigma YAML files (default: sigma_export)",
    )
    p_rules_sigma.set_defaults(func=cmd_rules_export_sigma)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return EXIT_OK

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
