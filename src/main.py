"""
Command-line interface.

Progress and messages go to stderr. Only results requested with --json go to stdout.

Exit codes: 0 nothing at or above --fail-on, 1 findings at or above --fail-on,
2 error or incomplete scan.
"""

import asyncio
import json
from pathlib import Path
from typing import Annotated, Any, Optional

import typer
from pydantic import ValidationError
from rich.markup import escape
from rich.table import Table
from typer.core import TyperGroup

from src import __version__
from src.config import get_settings
from src.core.exceptions import ConfigurationError, FuFuFaFaError
from src.core.logger import console, setup_logging
from src.scanners.base import SEVERITY_ORDER, Severity

EXIT_FINDINGS = 1
EXIT_ERROR = 2


class ErrorHandlingGroup(TyperGroup):
    """Shows expected errors as one line and exits with code 2."""

    def invoke(self, ctx: Any) -> Any:
        """Run a command."""
        try:
            return super().invoke(ctx)
        except FuFuFaFaError as e:
            message = str(e)
        except ValidationError as e:
            # The default text repeats the value, which may be a password.
            message = "Invalid configuration: " + "; ".join(
                f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()
            )
        except ModuleNotFoundError as e:
            message = (
                f"Python module {e.name} is missing. "
                'In the FuFuFaFa folder, run: pip install ".[all]"'
            )
        except OSError as e:
            message = f"{e.strerror or type(e).__name__}: {e.filename or ''}"
        except (typer.Exit, typer.Abort):
            raise
        except Exception as e:
            if hasattr(e, "exit_code"):  # usage errors; Typer may bundle its own Click
                raise
            # Python would exit with code 1, which means "findings" here.
            if ctx.params.get("debug"):
                console.print_exception(show_locals=False)  # locals may hold secrets
            message = (
                f"Unexpected {type(e).__name__}. Run with --debug before the command for details"
            )
        console.print(f"[error]❌ {escape(message)}[/]")
        raise typer.Exit(EXIT_ERROR)


app = typer.Typer(
    name="fufufafa",
    help="🛡️ FuFuFaFa - Framework for Unified Flaw & Fault Auditing",
    add_completion=True,
    rich_markup_mode="rich",
    no_args_is_help=True,
    cls=ErrorHandlingGroup,
    pretty_exceptions_show_locals=False,  # locals may hold secrets
)
secret_app = typer.Typer(help="🔐 Find leaked secrets", no_args_is_help=True)
cloud_app = typer.Typer(help="☁️ Find AWS misconfigurations", no_args_is_help=True)
iac_app = typer.Typer(help="📜 Scan Infrastructure as Code", no_args_is_help=True)
iam_app = typer.Typer(help="👤 Analyze IAM permissions", no_args_is_help=True)
container_app = typer.Typer(
    help="📦 Scan Dockerfiles, Kubernetes manifests and images", no_args_is_help=True
)
rules_app = typer.Typer(help="📏 List and check detection rules", no_args_is_help=True)

app.add_typer(secret_app, name="secret")
app.add_typer(cloud_app, name="cloud")
app.add_typer(iac_app, name="iac")
app.add_typer(iam_app, name="iam")
app.add_typer(container_app, name="container")
app.add_typer(rules_app, name="rules")

BANNER = """
╔═══════════════════════════════════════════════════════════════════════════╗
║                                                                           ║
║     ███████╗██╗   ██╗███████╗██╗   ██╗███████╗ █████╗ ███████╗ █████╗     ║
║     ██╔════╝██║   ██║██╔════╝██║   ██║██╔════╝██╔══██╗██╔════╝██╔══██╗    ║
║     █████╗  ██║   ██║█████╗  ██║   ██║█████╗  ███████║█████╗  ███████║    ║
║     ██╔══╝  ██║   ██║██╔══╝  ██║   ██║██╔══╝  ██╔══██║██╔══╝  ██╔══██║    ║
║     ██║     ╚██████╔╝██║     ╚██████╔╝██║     ██║  ██║██║     ██║  ██║    ║
║     ╚═╝      ╚═════╝ ╚═╝      ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝    ║
║                                                                           ║
║            Framework for Unified Flaw & Fault Auditing                    ║
║                   AWS Cloud Security Made Easy 😴                         ║
╚═══════════════════════════════════════════════════════════════════════════╝
"""


# Options shared by all scan commands
OutputOpt = Annotated[
    Optional[Path], typer.Option("--output", "-o", help="Write the results to a JSON file")
]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print the results as JSON to stdout")]
ReportOpt = Annotated[
    Optional[str],
    typer.Option("--report", help="Write reports: json, markdown, html, sarif (comma-separated)"),
]
ReportDirOpt = Annotated[
    Optional[Path], typer.Option("--report-dir", help="Directory for --report files")
]
FailOnOpt = Annotated[
    str,
    typer.Option(
        "--fail-on",
        help="Exit with code 1 from this severity on: critical, high, medium, low, "
        "info or never",
    ),
]
BaselineOpt = Annotated[
    Optional[Path], typer.Option("--baseline", help="Hide findings accepted in this file")
]
WriteBaselineOpt = Annotated[
    Optional[Path], typer.Option("--write-baseline", help="Accept all current findings")
]
BaselineDaysOpt = Annotated[
    Optional[int],
    typer.Option(
        "--baseline-days", min=1, help="New entries of --write-baseline expire after these days"
    ),
]
SaveOpt = Annotated[bool, typer.Option("--save", help="Save the results to the database")]
NotifyOpt = Annotated[bool, typer.Option("--notify", help="Send a summary to the webhook")]
ComplianceOpt = Annotated[
    Optional[str],
    typer.Option(
        "--compliance",
        help="Assess controls: cis-aws, pci-dss, nist-800-53, nist-csf, iso-27001, soc2, "
        "aws-waf-security (comma-separated)",
    ),
]
ProfileArg = Annotated[Optional[str], typer.Argument(help="AWS profile name")]
ProfileOpt = Annotated[
    Optional[str], typer.Option("--profile", "-p", help="AWS profile name (same as the argument)")
]


def version_callback(value: bool) -> None:
    """Print version and exit."""
    if value:
        typer.echo(f"FuFuFaFa v{__version__}")
        raise typer.Exit()


def banner_callback(value: bool) -> None:
    """Print banner and exit."""
    if value:
        typer.echo(BANNER)
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            "-v",
            callback=version_callback,
            is_eager=True,
            help="Show the version and exit",
        ),
    ] = None,
    banner: Annotated[
        Optional[bool],
        typer.Option(
            "--banner", callback=banner_callback, is_eager=True, help="Show the banner and exit"
        ),
    ] = None,
    debug: Annotated[bool, typer.Option("--debug", "-d", help="Show debug messages")] = False,
) -> None:
    """
    🛡️ FuFuFaFa - Framework for Unified Flaw & Fault Auditing

    Audits AWS security: leaked secrets, cloud misconfigurations, Infrastructure as Code,
    containers and IAM permissions.

    Exit codes: 0 clean, 1 findings at or above --fail-on, 2 error or incomplete scan.
    """
    setup_logging("DEBUG" if debug else None)


def _split(value: Optional[str]) -> Optional[list[str]]:
    """Split a comma-separated option."""
    items = [item.strip() for item in (value or "").split(",") if item.strip()]
    return items or None


def _finish(
    results: dict[str, Any],
    name: str,
    *,
    output: Optional[Path],
    as_json: bool,
    report: Optional[str],
    report_dir: Optional[Path],
    fail_on: str,
    baseline: Optional[Path],
    write_baseline: Optional[Path],
    baseline_days: Optional[int],
    save: bool,
    notify: bool,
    compliance: Optional[str] = None,
) -> None:
    """Show, store and send the results, then set the exit code."""
    from src.core import baseline as baselines
    from src.reports.generator import ReportGenerator, write_private

    if compliance:
        from src.core.compliance_mapper import assess

        # Before the baseline: an accepted finding still breaks a control.
        results["compliance"] = [assess(results, f) for f in _split(compliance) or []]
    if write_baseline:
        count = baselines.write_baseline(results, write_baseline, baseline_days)
        console.print(
            f"[success]✅ Baseline with {count} findings: {escape(str(write_baseline))}[/]"
        )
        if count > len(results["findings"]):
            console.print(
                f"[warning]⚠️ {count - len(results['findings'])} of them were kept from before, "
                "because this scan did not cover everything that the baseline does[/]"
            )
    if baseline:
        hidden = baselines.apply_baseline(results, baseline)
        console.print(f"[dim]{hidden} finding(s) hidden by the baseline[/]")
        if results["metadata"]["expired_exceptions"]:
            console.print(
                f"[warning]⚠️ {results['metadata']['expired_exceptions']} exception(s) "
                "in the baseline have expired[/]"
            )

    _show(results, name)
    if output:
        write_private(output, json.dumps(results, indent=2, default=str) + "\n")
        console.print(f"[success]✅ Results saved to: {escape(str(output))}[/]")
    if report:
        generator = ReportGenerator(str(report_dir) if report_dir else None)
        for path in generator.generate(results, formats=_split(report)):
            console.print(f"[success]✅ Report: {escape(str(path))}[/]")
    if as_json:
        typer.echo(json.dumps(results, indent=2, default=str))

    # The results are already shown and written, so a failure here loses nothing.
    if save:
        from src.database.session import save_scan

        console.print(f"[success]✅ Saved as scan {asyncio.run(save_scan(results))}[/]")
    if notify:
        from src.core.notifications import notify as send

        console.print(
            "[success]✅ Notification sent[/]"
            if send(results)
            else "[dim]No notification: below the severity threshold[/]"
        )

    if not write_baseline and _reaches(results, fail_on):
        raise typer.Exit(EXIT_FINDINGS)
    if results["errors"]:
        raise typer.Exit(EXIT_ERROR)


def _check_options(
    fail_on: str, report: Optional[str], compliance: Optional[str], notify: bool
) -> None:
    """Reject wrong options before a long scan, not after it."""
    if fail_on != "never" and fail_on not in {s.value for s in SEVERITY_ORDER}:
        raise ConfigurationError(f"Unknown severity for --fail-on: {fail_on}")
    if report:
        from src.reports.generator import EXTENSIONS

        for fmt in _split(report) or []:
            if fmt not in EXTENSIONS:
                raise ConfigurationError(
                    f"Unknown report format: {fmt}. Available: {', '.join(EXTENSIONS)}"
                )
    if compliance:
        from src.core.compliance_mapper import FRAMEWORKS

        for framework in _split(compliance) or []:
            if framework not in FRAMEWORKS:
                raise ConfigurationError(
                    f"Unknown framework: {framework}. Available: {', '.join(FRAMEWORKS)}"
                )
    if notify:
        from src.core.notifications import WebhookConfig

        WebhookConfig.from_settings()


def _reaches(results: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    limit = Severity(fail_on).rank
    return any(results["severity_counts"][s.value] for s in SEVERITY_ORDER if s.rank <= limit)


def _show(results: dict[str, Any], name: str) -> None:
    """Print the summary."""
    table = Table(title=f"📊 {name} Results")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    styles = {
        "critical": "red bold",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
        "info": "dim",
    }
    for severity, style in styles.items():
        count = results["severity_counts"][severity]
        table.add_row(f"[{style}]{severity.upper()}[/]", f"[{style}]{count}[/]")
    table.add_section()
    table.add_row("[bold]TOTAL[/]", f"[bold]{results['total_findings']}[/]")
    console.print(table)

    for assessment in results.get("compliance", []):
        table = Table(title=assessment["framework"])
        for column in ("Control", "Title", "Status"):
            table.add_column(column)
        colors = {"PASS": "green", "FAIL": "red", "ERROR": "yellow"}
        for control in assessment["controls"]:
            color = colors.get(control["status"], "dim")
            table.add_row(
                control["control_id"], control["title"], f"[{color}]{control['status']}[/]"
            )
        console.print(table)

    for text in results["metadata"].get("limitations", []):
        console.print(f"[dim]Note: {escape(text)}[/]")
    if results["errors"]:
        console.print("[warning]⚠️ The scan is incomplete. These checks could not run:[/]")
        for error in results["errors"]:
            console.print(
                f"  - {escape(error['component'])}: {escape(error['message'])} ({error['count']}x)"
            )
    elif not results["findings"]:
        console.print("[success]✅ No issues found![/]")


@secret_app.command("scan")
def secret_scan(
    target: Annotated[str, typer.Argument(help="File, directory, repository or git URL")],
    scan_history: Annotated[
        Optional[bool],
        typer.Option(
            "--history/--no-history",
            "-h/-H",
            help="Scan the git history of all branches too  [default: history]",
        ),
    ] = None,
    max_commits: Annotated[
        Optional[int],
        typer.Option("--max-commits", "-m", min=1, help="Commits to scan  [default: 1000]"),
    ] = None,
    entropy_threshold: Annotated[
        Optional[float],
        typer.Option(
            "--entropy",
            "-e",
            min=3.0,
            max=6.0,
            help="Entropy threshold for unknown secrets  [default: 4.5]",
        ),
    ] = None,
    no_entropy: Annotated[
        bool, typer.Option("--no-entropy", help="Report only known secret formats")
    ] = False,
    rules: Annotated[
        Optional[Path], typer.Option("--rules", help="Extra YAML rule file or directory")
    ] = None,
    exclude: Annotated[
        Optional[list[str]],
        typer.Option("--exclude", "-x", help="Glob to skip. Can be given more than once"),
    ] = None,
    ignores: Annotated[
        Optional[bool],
        typer.Option(
            "--ignores/--no-ignores",
            help="Honour .fufufafaignore and fufufafa:ignore comments of the target  "
            "[default: only for local paths]",
        ),
    ] = None,
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
    compliance: ComplianceOpt = None,
) -> None:
    """
    🔐 Find hardcoded credentials, API keys and private keys.

    Examples:
        fufufafa secret scan ./my-repo
        fufufafa secret scan https://github.com/org/repo --report sarif
        fufufafa secret scan . --no-history --exclude "tests/*"
    """
    from src.scanners.secrets.scanner import SecretScanner

    _check_options(fail_on, report, compliance, notify)
    scanner = SecretScanner(
        scan_git_history=scan_history,
        max_commits=max_commits,
        entropy_threshold=entropy_threshold,
        rules_path=str(rules) if rules else None,
        exclude_patterns=exclude,
        use_entropy=not no_entropy,
        show_progress=not as_json,
        use_ignores=ignores,
    )
    _finish(
        asyncio.run(scanner.scan(target)),
        "Secret Scan",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
        compliance=compliance,
    )


@cloud_app.command("scan")
def cloud_scan(
    profile: ProfileArg = None,
    profile_option: ProfileOpt = None,
    regions: Annotated[
        Optional[str],
        typer.Option("--regions", "-r", help="Comma-separated  [default: all enabled regions]"),
    ] = None,
    services: Annotated[
        Optional[str],
        typer.Option(
            "--services",
            "-s",
            help="Comma-separated: s3, iam, cloudtrail, ec2, rds, "
            "lambda, vpc, kms, guardduty  [default: all]",
        ),
    ] = None,
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
    compliance: ComplianceOpt = None,
) -> None:
    """
    ☁️ Find security misconfigurations in an AWS account. Read-only.

    Examples:
        fufufafa cloud scan my-profile
        fufufafa cloud scan --regions us-east-1,eu-west-1 --services s3,ec2
        fufufafa cloud scan --compliance cis-aws --report html
    """
    from src.scanners.aws_cloud.scanner import AWSCloudScanner

    _check_options(fail_on, report, compliance, notify)
    scanner = AWSCloudScanner(
        profile=profile_option or profile,
        regions=_split(regions),
        services=_split(services),
        show_progress=not as_json,
    )
    _finish(
        asyncio.run(scanner.scan()),
        "AWS Cloud Scan",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
        compliance=compliance,
    )


@cloud_app.command("attack-paths")
def cloud_attack_paths(
    profile: ProfileArg = None,
    profile_option: ProfileOpt = None,
    regions: Annotated[
        Optional[str],
        typer.Option("--regions", "-r", help="Comma-separated  [default: all enabled regions]"),
    ] = None,
    validate: Annotated[
        bool,
        typer.Option(
            "--validate", help="Check each step with the IAM policy simulator (read-only, slower)"
        ),
    ] = False,
    graph: Annotated[
        Optional[Path],
        typer.Option("--graph", help="Write the resource graph to a .json or .mmd (Mermaid) file"),
    ] = None,
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
) -> None:
    """
    🧭 Find chains from the internet to administrator access or data. Read-only.

    The paths are derived from the configuration. They are not tested attacks.

    Examples:
        fufufafa cloud attack-paths my-profile
        fufufafa cloud attack-paths --validate --graph paths.mmd
    """
    from src.reports.generator import write_private
    from src.scanners.attack_path import AttackPathScanner

    _check_options(fail_on, report, None, notify)
    if graph and graph.suffix not in (".json", ".mmd"):
        raise ConfigurationError("The --graph file must end in .json or .mmd")
    scanner = AttackPathScanner(
        profile=profile_option or profile, regions=_split(regions), validate=validate
    )
    results = asyncio.run(scanner.scan())
    if graph:
        write_private(graph, scanner.graph.export(graph.suffix[1:]))
        console.print(f"[success]✅ Graph: {escape(str(graph))}[/]")
    _finish(
        results,
        "Attack Path Analysis",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
    )


@iac_app.command("scan")
def iac_scan(
    path: Annotated[Path, typer.Argument(help="File or directory", exists=True)],
    framework: Annotated[
        Optional[str],
        typer.Option(
            "--framework",
            "-f",
            help="For example terraform, cloudformation, serverless "
            "or kubernetes  [default: these four]",
        ),
    ] = None,
    skip_checks: Annotated[
        Optional[str], typer.Option("--skip", help="Comma-separated check IDs to skip")
    ] = None,
    checkov_config: Annotated[
        Optional[Path],
        typer.Option(
            "--checkov-config",
            exists=True,
            dir_okay=False,
            help="Checkov configuration that you trust. A .checkov.yaml in PATH is not used",
        ),
    ] = None,
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
) -> None:
    """
    📜 Scan Terraform, CloudFormation, Serverless and Kubernetes files with Checkov.

    Examples:
        fufufafa iac scan ./terraform/
        fufufafa iac scan ./k8s/ -f kubernetes
    """
    from src.scanners.iac.scanner import IaCScanner

    _check_options(fail_on, report, None, notify)
    scanner = IaCScanner(
        framework=framework,
        skip_checks=_split(skip_checks),
        config_file=str(checkov_config) if checkov_config else None,
    )
    _finish(
        asyncio.run(scanner.scan(str(path))),
        "IaC Scan",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
    )


@iam_app.command("analyze")
def iam_analyze(
    profile: ProfileArg = None,
    profile_option: ProfileOpt = None,
    check_escalation: Annotated[
        bool, typer.Option("--escalation/--no-escalation", help="Find privilege escalation paths")
    ] = True,
    check_unused: Annotated[
        bool, typer.Option("--unused/--no-unused", help="Find roles not used for 90 days")
    ] = True,
    validate: Annotated[
        bool,
        typer.Option(
            "--validate", help="Check each step with the IAM policy simulator (read-only, slower)"
        ),
    ] = False,
    graph: Annotated[
        Optional[Path],
        typer.Option(
            "--graph",
            help="Write the privilege graph to a .json, .dot, .mmd (Mermaid) "
            "or .cypher (Neo4j) file",
        ),
    ] = None,
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
) -> None:
    """
    👤 Find risky IAM policies, trust relationships and privilege escalation paths.

    Examples:
        fufufafa iam analyze my-profile
        fufufafa iam analyze --graph iam.mmd --report html
    """
    from src.reports.generator import write_private
    from src.scanners.iam_analyzer.analyzer import IAMAnalyzer

    _check_options(fail_on, report, None, notify)
    if graph and graph.suffix not in (".json", ".dot", ".mmd", ".cypher"):
        raise ConfigurationError("The --graph file must end in .json, .dot, .mmd or .cypher")
    analyzer = IAMAnalyzer(
        profile=profile_option or profile,
        check_escalation=check_escalation,
        check_unused=check_unused,
        validate=validate,
    )
    results = asyncio.run(analyzer.scan())
    if graph and analyzer.graph:
        write_private(graph, analyzer.graph.export(graph.suffix[1:]))
        console.print(f"[success]✅ Graph: {escape(str(graph))}[/]")
    _finish(
        results,
        "IAM Analysis",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
    )


@container_app.command("scan")
def container_scan(
    target: Annotated[
        str, typer.Argument(help="Dockerfile, Kubernetes manifest, directory or image name")
    ],
    output: OutputOpt = None,
    as_json: JsonOpt = False,
    report: ReportOpt = None,
    report_dir: ReportDirOpt = None,
    fail_on: FailOnOpt = "high",
    baseline: BaselineOpt = None,
    write_baseline: WriteBaselineOpt = None,
    baseline_days: BaselineDaysOpt = None,
    save: SaveOpt = False,
    notify: NotifyOpt = False,
) -> None:
    """
    📦 Scan Dockerfiles, Kubernetes manifests, or an image (needs Trivy).

    Examples:
        fufufafa container scan ./deploy
        fufufafa container scan nginx:1.27
    """
    from src.scanners.container.scanner import ContainerScanner

    _check_options(fail_on, report, None, notify)
    _finish(
        asyncio.run(ContainerScanner().scan(target)),
        "Container Scan",
        output=output,
        as_json=as_json,
        report=report,
        report_dir=report_dir,
        fail_on=fail_on,
        baseline=baseline,
        write_baseline=write_baseline,
        baseline_days=baseline_days,
        save=save,
        notify=notify,
    )


@rules_app.command("list")
def rules_list(
    rules: Annotated[
        Optional[Path], typer.Option("--rules", help="Extra YAML rule file or directory")
    ] = None,
) -> None:
    """📏 List all rules from the YAML files."""
    from src.scanners.secrets.scanner import load_rules

    loaded = load_rules(str(rules) if rules else get_settings().secret_rules_path)
    for rule in loaded:
        typer.echo(f"{rule.id}\t{rule.severity.value}\t{rule.name}")
    console.print(f"[dim]{len(loaded)} rules[/]")


@rules_app.command("validate")
def rules_validate(
    path: Annotated[
        Optional[Path], typer.Argument(help="Rule file or directory  [default: bundled rules]")
    ] = None,
) -> None:
    """📏 Check rule files for mistakes."""
    from src.core.rules_engine import RulesEngine, default_rules_dir

    target = path or default_rules_dir()
    if not target.exists():
        raise ConfigurationError(f"Path does not exist: {target}")
    engine = RulesEngine(
        rules_dir=str(target) if target.is_dir() else None,
        rules_files=[] if target.is_dir() else [str(target)],
    )
    count = len(engine.rules)
    for problem in engine.problems:
        console.print(f"[error]❌ {escape(problem)}[/]")
    if engine.problems or not count:
        raise ConfigurationError(f"{count} valid rules, {len(engine.problems)} problems")
    console.print(f"[success]✅ {count} valid rules[/]")


@app.command("report")
def convert_report(
    results_file: Annotated[
        Path, typer.Argument(help="JSON file written by --output", exists=True, dir_okay=False)
    ],
    formats: Annotated[
        str, typer.Option("--format", "-f", help="json, markdown, html, sarif (comma-separated)")
    ] = "html",
    report_dir: ReportDirOpt = None,
) -> None:
    """📄 Create reports from saved results."""
    from src.reports.generator import ReportGenerator

    try:
        data = json.loads(results_file.read_text(encoding="utf-8"))
        data = data.get("scan_results", data)
        if not isinstance(data["findings"], list):
            raise TypeError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ConfigurationError(f"Not a FuFuFaFa result file: {results_file}") from None
    generator = ReportGenerator(str(report_dir) if report_dir else None)
    for path in generator.generate(data, formats=_split(formats)):
        console.print(f"[success]✅ Report: {escape(str(path))}[/]")


@app.command("history")
def show_history(
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="Number of scans")] = 20,
) -> None:
    """🗂️ List scans saved with --save."""
    from src.database.session import list_scans

    table = Table(title="🗂️ Saved Scans")
    for column in ("ID", "Started", "Type", "Status", "Critical", "High", "Target"):
        table.add_column(column)
    for scan in asyncio.run(list_scans(limit)):
        counts = scan.severity_counts
        table.add_row(
            str(scan.id),
            scan.started_at.strftime("%Y-%m-%d %H:%M"),
            scan.scan_type,
            scan.status,
            str(counts.get("critical", 0)),
            str(counts.get("high", 0)),
            escape(scan.target),
        )
    console.print(table)


@app.command("config")
def show_config() -> None:
    """⚙️ Show the configuration. Passwords and tokens are not shown."""
    settings = get_settings()
    table = Table(title="⚙️ FuFuFaFa Configuration")
    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    rows = {
        "Version": settings.app_version,
        "Log level": settings.log_level,
        "Database": (
            "FUFUFAFA_DATABASE_URL"
            if settings.database_url
            else f"{settings.postgres_host}:{settings.postgres_port}/{settings.postgres_db}"
        ),
        "Redis": f"{settings.redis_host}:{settings.redis_port}",
        "AWS region": settings.aws_region,
        "AWS profile": settings.aws_profile or "(default)",
        "Parallel AWS checks": settings.max_concurrent_scans,
        "Scan timeout (s)": settings.scan_timeout,
        "Extra secret rules": settings.secret_rules_path or "(none)",
        "Git token": f"for {settings.git_token_host}" if settings.git_token else "(none)",
        "Webhook": settings.webhook_type if settings.webhook_url else "(none)",
        "Report directory": settings.report_output_dir,
        "Report format": settings.report_format,
    }
    for name, value in rows.items():
        table.add_row(name, escape(str(value)))
    console.print(table)


@app.command("init-db")
def init_database() -> None:
    """🗄️ Create the database tables."""
    from src.database.session import init_db

    asyncio.run(init_db())
    console.print("[success]✅ Database initialized[/]")


if __name__ == "__main__":
    app()
