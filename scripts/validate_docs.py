#!/usr/bin/env python3
"""Deterministic document validator for AegisFleet research & design deliverables."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DOC_CONTRACTS: dict[str, dict[str, object]] = {
    "docs/research/01-oss-k8s-sre-agents.md": {
        "min_lines": 90,
        "min_urls": 6,
        "required_h2": [
            "调研范围",
            "核心开源项目对比",
            "架构模式提炼",
            "对 AegisFleet 的复用与避坑结论",
            "参考来源",
        ],
    },
    "docs/research/02-oss-fleet-tailscale-ops.md": {
        "min_lines": 90,
        "min_urls": 6,
        "required_h2": [
            "调研范围",
            "监控与轻量采集方案",
            "网络与远程执行方案",
            "持久状态与编排引擎",
            "对 AegisFleet 的选型建议",
            "参考来源",
        ],
    },
    "docs/research/03-papers-and-benchmarks.md": {
        "min_lines": 90,
        "min_urls": 6,
        "required_h2": [
            "调研范围",
            "核心基准与论文全景",
            "关键失效模式与根因瓶颈",
            "评测指标体系",
            "对 AegisFleet 设计的指导结论",
            "参考来源",
        ],
    },
    "docs/research/04-industry-blogs-and-commercial.md": {
        "min_lines": 90,
        "min_urls": 6,
        "required_h2": [
            "调研范围",
            "商业与云厂商架构分类",
            "代表性方案深度拆解",
            "生产落地核心教训",
            "对 AegisFleet 的差异化启示",
            "参考来源",
        ],
    },
    "docs/research/05-twitter-youtube-practitioner-insights.md": {
        "min_lines": 80,
        "min_urls": 5,
        "required_h2": [
            "调研范围",
            "视频演讲与社区高频共识",
            "自动化修复的争议与真实边界",
            "告警降噪与人机协同体验",
            "对 AegisFleet 的产品启示",
            "参考来源",
        ],
    },
    "docs/research/06-safety-remediation-and-dispatch-patterns.md": {
        "min_lines": 90,
        "min_urls": 5,
        "required_h2": [
            "调研范围",
            "权限隔离与防失控护栏",
            "提示注入与恶意日志防御",
            "人机派单与升级路由模式",
            "幂等回滚与审计设计",
            "参考来源",
        ],
    },
    "docs/product/PRD.md": {
        "min_lines": 120,
        "min_urls": 0,
        "required_h2": [
            "产品愿景与定位",
            "目标用户与核心痛点",
            "核心场景与用户旅程",
            "功能架构与优先级",
            "人机协同与派单体验",
            "非功能需求与成功指标",
            "开源复用与边界取舍",
        ],
        "required_terms": ["AegisFleet", "L0", "L1", "L2", "L3", "L4", "R0", "R3", "HUMAN_TICKET", "RUNBOOK_AUTO"],
    },
    "docs/design/ARCHITECTURE.md": {
        "min_lines": 140,
        "min_urls": 0,
        "required_h2": [
            "总体架构与设计原则",
            "双平面统一抽象",
            "采集关联与诊断引擎",
            "持久状态机与数据模型",
            "典型拓扑与部署架构",
            "关键时序与失效恢复",
        ],
        "required_terms": [
            "AegisFleet",
            "DETECTED",
            "CORRELATED",
            "INVESTIGATING",
            "PROPOSED",
            "AWAITING_APPROVAL",
            "EXECUTING",
            "VERIFYING",
            "RESOLVED",
            "ESCALATED",
            "ROLLED_BACK",
        ],
        "require_mermaid": True,
    },
    "docs/design/SAFETY_AND_DISPATCH.md": {
        "min_lines": 130,
        "min_urls": 0,
        "required_h2": [
            "安全设计原则与信任边界",
            "自治等级与风险矩阵",
            "故障派单路由协议",
            "防失控护栏与防锁死机制",
            "策略与 Runbook 规范示例",
            "提示注入防御与不可变审计",
        ],
        "required_terms": [
            "L0",
            "L1",
            "L2",
            "L3",
            "L4",
            "R0",
            "R1",
            "R2",
            "R3",
            "RUNBOOK_AUTO",
            "SRE_AGENT_LOOP",
            "CODING_AGENT_PR",
            "HUMAN_TICKET",
        ],
        "require_mermaid": True,
    },
    "docs/design/EVAL_AND_ROADMAP.md": {
        "min_lines": 120,
        "min_urls": 0,
        "required_h2": [
            "技术栈选型与权衡",
            "离线与在线评测体系",
            "从 L1 到 L3 的灰度准入门禁",
            "分阶段研发路线图",
            "代码仓库蓝图与成本模型",
        ],
        "required_terms": ["AegisFleet", "L1", "L2", "L3", "R1", "SREGym", "ITBench"],
    },
}

FORBIDDEN_PATTERNS = [
    (re.compile(r"\b(?:TODO|TBD|FIXME|XXX)\b"), "unresolved placeholder token"),
    (re.compile(r"Lorem ipsum", re.IGNORECASE), "lorem ipsum placeholder"),
    (re.compile(r"example\.com/placeholder", re.IGNORECASE), "placeholder URL"),
    (
        re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?!/\d+)\b"),
        "tailscale CGNAT IPv4 literal leaked",
    ),
    (
        re.compile(r"(?:/Users/|/home/|C:\\Users\\)[A-Za-z0-9._-]+"),
        "local filesystem user path leaked",
    ),
    (
        re.compile(r"open\.feishu\.cn/open-apis/bot/v2/hook/(?!secret-token\b|<)[A-Za-z0-9_-]{8,}"),
        "Feishu webhook token leaked",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "private key material leaked",
    ),
    (
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|tskey-[A-Za-z0-9_-]{12,})\b"),
        "API or auth token leaked",
    ),
]


def load_extra_denylist() -> list[tuple[re.Pattern[str], str]]:
    """Optionally load local untracked regex denylist from AEGIS_LOCAL_DENYLIST_FILE."""
    denylist_path = os.environ.get("AEGIS_LOCAL_DENYLIST_FILE", "").strip()
    if not denylist_path:
        return []
    path = Path(denylist_path)
    if not path.is_file():
        return []
    patterns: list[tuple[re.Pattern[str], str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append((re.compile(line), "matched local denylist pattern"))
    return patterns

SUPPORTED_MERMAID_STARTS = (
    "flowchart ",
    "graph ",
    "sequenceDiagram",
    "stateDiagram",
    "classDiagram",
    "erDiagram",
    "xychart-beta",
)


def validate_mermaid_blocks(text: str, rel_path: str) -> list[str]:
    errors: list[str] = []
    lines = text.splitlines()
    in_mermaid = False
    block_start = 0
    block_lines: list[str] = []
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not in_mermaid and stripped.startswith("```mermaid"):
            in_mermaid = True
            block_start = idx
            block_lines = []
        elif in_mermaid and stripped.startswith("```"):
            in_mermaid = False
            first_non_empty = next((l.strip() for l in block_lines if l.strip() and not l.strip().startswith("%%")), "")
            if not first_non_empty:
                errors.append(f"{rel_path}:{block_start}: empty mermaid block")
            elif not first_non_empty.startswith(SUPPORTED_MERMAID_STARTS):
                errors.append(f"{rel_path}:{block_start}: unsupported mermaid diagram type: {first_non_empty!r}")
        elif in_mermaid:
            block_lines.append(line)
    if in_mermaid:
        errors.append(f"{rel_path}:{block_start}: unclosed mermaid fence")
    return errors


def validate_file(rel_path: str) -> list[str]:
    errors: list[str] = []
    path = ROOT / rel_path
    if not path.is_file():
        return [f"missing file: {rel_path}"]
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    contract = DOC_CONTRACTS.get(rel_path, {})

    min_lines = int(contract.get("min_lines", 20))
    if len(lines) < min_lines:
        errors.append(f"{rel_path}: too short ({len(lines)} lines < {min_lines})")

    h2_headings = [m.group(1).strip() for m in re.finditer(r"^##\s+(.+)$", text, re.MULTILINE)]
    for req in contract.get("required_h2", []):
        if not any(req in heading for heading in h2_headings):
            errors.append(f"{rel_path}: missing required H2 section containing {req!r}")

    min_urls = int(contract.get("min_urls", 0))
    if min_urls > 0:
        urls = set(re.findall(r"https?://[^\s\)\]>\"']+", text))
        if len(urls) < min_urls:
            errors.append(f"{rel_path}: insufficient external URLs ({len(urls)} < {min_urls})")

    for term in contract.get("required_terms", []):
        if term not in text:
            errors.append(f"{rel_path}: missing canonical term {term!r}")

    if contract.get("require_mermaid") and "```mermaid" not in text:
        errors.append(f"{rel_path}: missing required Mermaid diagram block")

    for pat, label in FORBIDDEN_PATTERNS + load_extra_denylist():
        m = pat.search(text)
        if m:
            errors.append(f"{rel_path}: forbidden pattern ({label}): {m.group(0)!r}")

    errors.extend(validate_mermaid_blocks(text, rel_path))

    # Semantic regression invariants (added in Wave 3 & hardened in Wave 4 polish)
    if rel_path.startswith(("docs/design/", "docs/product/")) or rel_path == "README.md":
        if re.search(r"\bDeletePodOnce\b", text):
            errors.append(f"{rel_path}: forbidden action 'DeletePodOnce' (must use PDB-safe 'EvictPodOnce' via policy/v1 Eviction API)")
        if re.search(r"ROLLED_BACK\s*-->\s*ESCALATED", text):
            errors.append(f"{rel_path}: forbidden state edge 'ROLLED_BACK --> ESCALATED' (ROLLED_BACK must remain terminal)")
    if rel_path == "docs/design/SAFETY_AND_DISPATCH.md":
        if "tailscale-host" in text:
            errors.append(f"{rel_path}: inconsistent plane enum 'tailscale-host' (must use canonical 'host' or 'k8s')")
        if "ScaleWorkload" not in text:
            errors.append(f"{rel_path}: missing 'ScaleWorkload' in closed action catalog")
        # Check YAML Runbook blocks don't pair L3/RUNBOOK_AUTO with rollback.kind: None
        for block_idx, yaml_block in enumerate(re.findall(r"```yaml\n(.*?)```", text, re.DOTALL), 1):
            has_l3 = bool(re.search(r"(?:autonomyCeiling|autonomy):\s*L3|dispatchTarget:\s*RUNBOOK_AUTO", yaml_block))
            has_none_rb = bool(re.search(r"rollback:\s*\n\s*kind:\s*None\b", yaml_block))
            if has_l3 and has_none_rb:
                errors.append(f"{rel_path}: yaml block #{block_idx} pairs L3/RUNBOOK_AUTO with rollback.kind: None")
        if "ExecuteForward" not in text or "ExecuteRollback" not in text or "ExecuteHalfOpenProbe" not in text:
            errors.append(f"{rel_path}: Cedar policy must separate ExecuteForward, ExecuteHalfOpenProbe, and ExecuteRollback")
        if "authenticated_probe" not in text:
            errors.append(f"{rel_path}: missing source_trust 'authenticated_probe' requirement for PEP predicates")
    if rel_path == "README.md":
        if "80% 的真实减负" in text:
            errors.append("README.md: unmeasured '80% 的真实减负' claim must be replaced with grounded qualitative framing")
        if "Windows / WSL2 **不能**作为 Tailscale SSH 服务端" in text:
            errors.append("README.md: inaccurate blanket claim that WSL2 cannot run Tailscale SSH server")

    # Check relative markdown links resolve to existing files when targeting local docs
    for m in re.finditer(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)", text):
        target = m.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        resolved = (path.parent / target).resolve()
        if not resolved.exists():
            # Allow references to other Wave 1 sibling docs only during single-file check
            if "--all" in sys.argv:
                errors.append(f"{rel_path}: broken relative link -> {target}")

    return errors


def validate_privacy_only(rel_path: str) -> list[str]:
    path = ROOT / rel_path
    if not path.is_file():
        return [f"missing file: {rel_path}"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for pat, label in FORBIDDEN_PATTERNS + load_extra_denylist():
        m = pat.search(text)
        if m:
            errors.append(f"{rel_path}: forbidden pattern ({label}): {m.group(0)!r}")
    return errors


def validate_baseline() -> list[str]:
    errors: list[str] = []
    for req in ("README.md", "docs/SPEC_CONTRACT.md", "scripts/validate_docs.py"):
        if not (ROOT / req).is_file():
            errors.append(f"missing baseline file: {req}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate AegisFleet docs")
    parser.add_argument("--baseline", action="store_true", help="Validate Wave 0 baseline files")
    parser.add_argument("--file", action="append", default=[], help="Validate specific relative file path(s)")
    parser.add_argument("--all", action="store_true", help="Validate all contract documents and cross-doc links")
    args = parser.parse_args()

    errors: list[str] = []
    if args.baseline:
        errors.extend(validate_baseline())
    for rel in args.file:
        errors.extend(validate_file(rel))
    if args.all:
        errors.extend(validate_baseline())
        for rel in DOC_CONTRACTS:
            errors.extend(validate_file(rel))
        errors.extend(validate_file("README.md"))
        for deploy_rel in (
            "deploy/DEPLOY_HUB.md",
            "deploy/config.example.yaml",
            "deploy/docker-compose.hub.yml",
            "deploy/aegisfleet.service",
            "deploy/watchdog-peer.sh",
        ):
            errors.extend(validate_privacy_only(deploy_rel))

    if not (args.baseline or args.file or args.all):
        parser.print_help()
        return 2

    if errors:
        print("VALIDATION FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("VALIDATION OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
