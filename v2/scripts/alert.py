#!/usr/bin/env python3
"""v2 alert —— 首层规则判定 + GitHub Issue / 企业微信通知（幂等）。

规则集：layer1（无基线、无历史依赖），每条 anomaly 带 reporter（报告方）字段供本地 triage 门控：
  data:no_snapshots / data:invalid_timestamp / data:missing_target:<provider>
  freshness:stale_snapshot（默认 120 min，ALERT_MAX_AGE_MINUTES）
  warmup:origin_failed
  availability:<provider>（3 次 attempt 后 final_ok == false）
  timeout:<provider>（attempt error 含 timeout 且 time_total >= PROBE_TIMEOUT）
  dns_fail:<provider>（time_namelookup == 0 且 error 含 resolve）
  tls_fail:<provider>（https 且 ssl_verify_result != 0 或 TLS 握手未完成而 TCP 已连上）
  http_5xx:<provider> / http_4xx:<provider>（最终状态码）
  redirect_loop:<provider>（>5 跳或链内 URL 重复）
  bytes_zero:<provider>:<path>（200 但 0 字节）
  recovered_on_retry:<provider>（P3，仅记录于 observations，不告警、不计入指纹）

输出（R2）：jobs/<job_id>/anomalies.json（全部字段已脱敏，见 lib.common.mask_host）
通知：GitHub Issue（按 (site_key, fp) 去重 + 冷却，同日仅发一次企微），幂等标记落
  jobs/<job_id>/notify/<event>-<site_key>-<fp>.json

环境变量：R2 凭据（CF_ACCESS_KEY/CF_SECRET_ACCESS_KEY/CF_S3_API_ENDPOINT/R2_BUCKET）
          GH_TOKEN（或 GITHUB_TOKEN）、GITHUB_REPOSITORY、WECOM_WEBHOOK_URL（可空）
          ALERT_MAX_AGE_MINUTES(120) / ALERT_LABEL(edge-alert) / ALERT_COOLDOWN_HOURS(6)
          PROBE_TIMEOUT(10) —— timeout 规则阈值，与 probe.py 单 attempt 超时一致
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_json,
    get_text,
    mask_host,
    now_iso,
    parse_utc,
    put_json,
    r2_client,
)

SEVERITY_RANK = {"P1": 0, "P2": 1, "P3": 2}
MAX_WECOM_CONTENT_BYTES = 3800
API = "https://api.github.com"
PROBE_TIMEOUT = float(env("PROBE_TIMEOUT", "10") or "10")


# ----------------------------------------------------------------------------- 规则

def _anomaly(severity: str, key: str, target: str, title: str, detail: str, reporter: str | None = None) -> dict:
    return {"severity": severity, "key": key, "target": target, "title": title, "detail": detail, "reporter": reporter or target}


def evaluate_site(site_key: str, group: dict, lines: list, now: datetime, max_age_minutes: int) -> dict:
    anomalies: list = []
    observations: list = []
    notes: list = []

    if not lines:
        anomalies.append(_anomaly("P1", "data:no_snapshots", "data", "该站点组没有可用探测快照", f"group_id={site_key}"))
        return _finish_site(site_key, None, anomalies, notes, [], observations)

    # 时间戳与新鲜度
    stamps = []
    for ln in lines:
        dt = parse_utc(ln.get("probe_timestamp_utc"))
        if dt is None:
            anomalies.append(
                _anomaly("P1", "data:invalid_timestamp", "data", "快照缺少有效 probe_timestamp_utc", f"{ln.get('provider')}/{ln.get('domain_label')}")
            )
        else:
            stamps.append(dt)
    latest_ts = max(stamps) if stamps else None
    if latest_ts is not None:
        age_min = (now - latest_ts).total_seconds() / 60.0
        if age_min > max_age_minutes:
            anomalies.append(
                _anomaly(
                    "P1",
                    "freshness:stale_snapshot",
                    "workflow",
                    "快照数据过期",
                    f"最新快照距今 {age_min:.1f} min（阈值 {max_age_minutes} min）",
                )
            )

    # 源站预热（P2，独立于站点指标）
    for ln in lines:
        warmup = ln.get("warmup")
        if isinstance(warmup, dict):
            result = warmup.get("result") or {}
            if result.get("ok") is False:
                anomalies.append(
                    _anomaly(
                        "P2",
                        "warmup:origin_failed",
                        "origin-warmup",
                        "源站预热请求失败（独立统计，不计入站点指标）",
                        f"url={mask_host(warmup.get('url'))}, status={result.get('status')}, error={result.get('error')}",
                        reporter="origin",
                    )
                )
            break

    # 配置声明的 provider 是否都在
    expected = set()
    if group.get("origin"):
        expected.add("origin")
    for d in group.get("domains") or []:
        if d.get("edgeone_host"):
            expected.add("edgeone")
        if d.get("cloudflare_host"):
            expected.add("cloudflare")
        if d.get("host"):
            expected.add("site")
    present = {ln.get("provider") for ln in lines}
    for provider in sorted(expected - present):
        anomalies.append(
            _anomaly("P1", f"data:missing_target:{provider}", provider, f"缺少目标 {provider} 的探测记录", f"已出现：{sorted(p for p in present if p)}")
        )

    # 可用性与深度规则（timeout / dns / tls / 5xx / 4xx / redirect_loop / bytes_zero / recovered）
    by_provider: dict = {}
    for ln in lines:
        by_provider.setdefault(str(ln.get("provider")), []).append(ln)

    for provider in sorted(by_provider):
        target_lines = by_provider[provider]
        total = 0
        failed_parts = []
        rule_hits: dict = {}

        def hit(rule: str, severity: str, title: str, part: str) -> None:
            bucket_ = rule_hits.setdefault(rule, {"severity": severity, "title": title, "parts": []})
            if len(bucket_["parts"]) < 8:
                bucket_["parts"].append(part)

        for ln in target_lines:
            label = ln.get("domain_label") or "group"
            is_https = str(ln.get("base_url") or "").startswith("https://")
            for obj in ln.get("objects") or []:
                total += 1
                attempts = obj.get("attempts") or []
                final = attempts[-1] if attempts else obj
                code = obj.get("status") or final.get("http_code") or 0
                where = f"{label} {mask_host(obj.get('url'))}"
                if not obj.get("ok"):
                    failed_parts.append(f"{where} status={obj.get('status')} error={obj.get('error')}")
                elif code == 200 and obj.get("bytes") == 0:
                    anomalies.append(
                        _anomaly(
                            "P2",
                            f"bytes_zero:{provider}:{obj.get('path')}",
                            provider,
                            f"{provider} 返回 200 但响应体为 0 字节",
                            f"{where} status={obj.get('status')}",
                        )
                    )
                # timeout：attempt error 含 timeout 且 time_total 达到单 attempt 超时阈值
                for a in attempts:
                    err = str(a.get("error") or "").lower()
                    if ("timeout" in err or "timed out" in err) and float(a.get("time_total") or 0) >= PROBE_TIMEOUT * 0.9:
                        hit("timeout", "P1", f"{provider} 请求超时", f"{where} attempt={a.get('attempt_no')} time_total={a.get('time_total')}s")
                        break
                # dns_fail：解析阶段为 0 且错误含 resolve
                for a in attempts:
                    if float(a.get("time_namelookup") or 0) == 0 and re.search(r"resolv", str(a.get("error") or ""), re.I):
                        hit("dns_fail", "P1", f"{provider} DNS 解析失败", f"{where} error={a.get('error')}")
                        break
                # tls_fail：https 且证书校验非 0，或 TCP 已连上但 TLS 握手未完成
                if is_https:
                    for a in attempts:
                        svr = a.get("ssl_verify_result")
                        tcp_up = float(a.get("time_connect") or 0) > 0
                        tls_missing = float(a.get("time_appconnect") or 0) == 0 and tcp_up
                        if (svr not in (0, None)) or tls_missing:
                            hit("tls_fail", "P1", f"{provider} TLS 异常", f"{where} ssl_verify_result={svr} time_appconnect={a.get('time_appconnect')}")
                            break
                if code >= 500:
                    hit("http_5xx", "P1", f"{provider} 返回 5xx", f"{where} status={code}")
                elif 400 <= code < 500:
                    hit("http_4xx", "P2", f"{provider} 返回 4xx", f"{where} status={code}")
                if obj.get("redirect_loop"):
                    hit("redirect_loop", "P1", f"{provider} 重定向环/超跳", f"{where} chain_len={len(obj.get('redirect_chain') or [])}")
                if obj.get("recovered_on_retry"):
                    observations.append(
                        _anomaly("P3", f"recovered_on_retry:{provider}", provider, f"{provider} 首试失败、重试恢复（仅记录不告警）", where)
                    )
        if failed_parts:
            rate = round(len(failed_parts) / max(total, 1), 4)
            anomalies.append(
                _anomaly(
                    "P1",
                    f"availability:{provider}",
                    provider,
                    f"{provider} 存在对象探测失败（{len(failed_parts)}/{total}，failure_rate={rate}）",
                    "; ".join(failed_parts[:8]) + (" ..." if len(failed_parts) > 8 else ""),
                )
            )
        for rule, info in sorted(rule_hits.items()):
            anomalies.append(
                _anomaly(info["severity"], f"{rule}:{provider}", provider, info["title"], "; ".join(info["parts"]))
            )

    notes.append("规则集 layer1：未启用基线/趋势类规则（无 latency、bytes_drift 判定）。")
    notes.append("探测请求带 Cache-Control: no-cache，sample_hit_ratio 仅作参考，不参与告警。")
    notes.append("recovered_on_retry 为 P3 观察项，计入 observations，不告警、不影响指纹。")

    targets = []
    for ln in lines:
        targets.append(
            {
                "provider": ln.get("provider"),
                "domain_label": ln.get("domain_label") or "",
                "base_url": mask_host(ln.get("base_url")),
                "avg_response_ms": ln.get("avg_response_ms"),
                "sample_hit_ratio": ln.get("sample_hit_ratio"),
                "object_failure_rate": ln.get("object_failure_rate"),
                "paths": ln.get("paths") or [],
            }
        )
    return _finish_site(site_key, latest_ts, anomalies, notes, targets, observations)


def _finish_site(site_key: str, latest_ts, anomalies: list, notes: list, targets: list, observations: list | None = None) -> dict:
    ordered = sorted(anomalies, key=lambda a: (SEVERITY_RANK.get(a["severity"], 9), a["key"]))
    if ordered:
        source = "|".join(f"{a['severity']}:{a['key']}" for a in ordered)
        fp = hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]
    else:
        fp = "ok"
    return {
        "site_key": site_key,
        "status": "ALERT" if ordered else "OK",
        "highest_severity": ordered[0]["severity"] if ordered else "OK",
        "fingerprint": fp,
        "anomaly_count": len(ordered),
        "probe_timestamp_utc": now_iso(latest_ts) if latest_ts else None,
        "anomalies": ordered,
        "observations": observations or [],
        "targets": targets,
        "notes": notes,
    }


# ----------------------------------------------------------------------------- 渲染

def render_alert_body(site: dict, job_id: str) -> str:
    lines = [
        f"### Edge Probe 告警 · 站点组 `{site['site_key']}`",
        "",
        f"- job：`{job_id}`",
        f"- 检测时间 (UTC)：`{now_iso()}`",
        f"- 探测时间 (UTC)：`{site.get('probe_timestamp_utc')}`",
        f"- 状态：**{site['status']}**（最高级别 `{site['highest_severity']}`，异常 {site['anomaly_count']} 项，指纹 `{site['fingerprint']}`）",
        "- 规则集：`layer1`（无基线规则）",
        "",
    ]
    if site.get("targets"):
        lines += ["| provider | 域名 | 平均响应(ms) | 样本命中率 | 对象失败率 |", "| --- | --- | ---: | ---: | ---: |"]
        for t in site["targets"]:
            lines.append(
                f"| `{t['provider']}` | {t.get('domain_label') or '-'} | {t.get('avg_response_ms')} | {t.get('sample_hit_ratio')} | {t.get('object_failure_rate')} |"
            )
        lines.append("")
    lines += ["#### 异常明细", ""]
    for a in site["anomalies"]:
        lines.append(f"- **[{a['severity']}] {a['title']}**：`{a['key']}` — {a['detail']}")
    lines += ["", "> 完整证据：R2 `jobs/" + job_id + "/`（probe/*.json 全量遥测）；本地事实：`artifacts/" + job_id + "/facts.json`。主机名已脱敏。"]
    return "\n".join(lines)


def issue_body(site: dict, job_id: str) -> str:
    anchor = f"<!-- edge-probe-issue site={site['site_key']} fp={site['fingerprint']} -->"
    return render_alert_body(site, job_id) + "\n\n" + anchor


def comment_body(event: str, site: dict, job_id: str) -> str:
    marker = f"<!-- edge-probe:v2 job={job_id} site={site['site_key']} fp={site['fingerprint']} event={event} -->"
    if event == "recovery":
        text = [
            f"### Edge Probe 恢复 · 站点组 `{site['site_key']}`",
            "",
            f"- job：`{job_id}`",
            f"- 检测时间 (UTC)：`{now_iso()}`",
            "- 本轮判定：**OK**，未检测到异常（规则集 layer1）。",
            "- 本 Issue 自动关闭。",
        ]
        return "\n".join(text) + "\n\n" + marker
    return render_alert_body(site, job_id) + "\n\n" + marker


def wecom_content(event: str, site: dict, job_id: str, issue_url: str | None) -> str:
    if event == "recovery":
        parts = [
            "### EdgeProbe 告警已恢复",
            "> 状态：<font color=\"info\">RECOVERY</font>",
            f"- 站点组：`{site['site_key']}`",
            f"- job：`{job_id}`",
            f"- 探测时间 (UTC)：`{site.get('probe_timestamp_utc')}`",
        ]
        if issue_url:
            parts.append(f"- 关联 Issue：[查看详情]({issue_url})")
        content = "\n".join(parts)
    else:
        highest = site.get("highest_severity", "P1")
        color = "warning" if highest == "P1" else "comment"
        parts = [
            f"### EdgeProbe 异常告警 [{highest}]",
            f"> 状态：<font color=\"{color}\">ALERT</font>",
            f"- 站点组：`{site['site_key']}`",
            f"- job：`{job_id}`",
            f"- 探测时间 (UTC)：`{site.get('probe_timestamp_utc')}`",
            f"- 异常数：`{site.get('anomaly_count')}`（指纹：`{site.get('fingerprint')}`）",
        ]
        for a in site.get("anomalies", [])[:8]:
            parts.append(f"- **[{a['severity']}]** {a['title']}（{a['detail']}）")
        remaining = site.get("anomaly_count", 0) - 8
        if remaining > 0:
            parts.append(f"- ... 其余 {remaining} 项详见 Issue")
        if issue_url:
            parts.append(f"- 关联 Issue：[查看详情]({issue_url})")
        content = "\n".join(parts)
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_WECOM_CONTENT_BYTES:
        content = encoded[: MAX_WECOM_CONTENT_BYTES - 24].decode("utf-8", errors="ignore") + "\n...（内容已截断）"
    return content


# ----------------------------------------------------------------------------- GitHub / WeCom

class GitHub:
    def __init__(self, token: str, repo: str, dry_run: bool = False):
        self.token = token
        self.repo = repo
        self.dry_run = dry_run

    def request(self, method: str, path: str, payload=None, timeout: float = 25.0):
        if self.dry_run and method != "GET":
            print(f"[dry-run] {method} {path} {json.dumps(payload, ensure_ascii=False)[:200] if payload else ''}")
            return 200, {"number": 0, "html_url": "https://github.example/dry-run", "dry_run": True}
        url = path if path.startswith("http") else f"{API}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "edge-probe-alert/2.0",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                body = {"message": raw[:300]}
            return exc.code, body

    def open_issues(self, site_key: str) -> list:
        query = urllib.parse.urlencode({"state": "open", "labels": f"{env('ALERT_LABEL', 'edge-alert')},site:{site_key}", "per_page": 30})
        code, items = self.request("GET", f"/repos/{self.repo}/issues?{query}")
        if code != 200 or not isinstance(items, list):
            print(f"[warn] list issues failed: {code} {str(items)[:200]}")
            return []
        return [it for it in items if "pull_request" not in it]

    def ensure_label(self, name: str, color: str = "d93f0b") -> None:
        code, _ = self.request("GET", f"/repos/{self.repo}/labels/{urllib.parse.quote(name, safe='')}")
        if code == 404:
            self.request("POST", f"/repos/{self.repo}/labels", {"name": name, "color": color})

    def comments(self, number: int) -> list:
        code, items = self.request("GET", f"/repos/{self.repo}/issues/{number}/comments?per_page=100")
        if code != 200 or not isinstance(items, list):
            return []
        return items


def last_alert_fp(issue: dict, comments: list) -> str | None:
    pattern = re.compile(r"edge-probe:v2 job=\S+ site=\S+ fp=(\S+) event=alert")
    for c in reversed(comments):
        m = pattern.search(c.get("body") or "")
        if m:
            return m.group(1)
    m = re.search(r"edge-probe-issue site=\S+ fp=(\S+)", issue.get("body") or "")
    return m.group(1) if m else None


def has_job_marker(comments: list, job_id: str) -> bool:
    needle = f"edge-probe:v2 job={job_id} "
    return any(needle in (c.get("body") or "") for c in comments)


def send_wecom(content: str, dry_run: bool = False) -> bool:
    webhook = env("WECOM_WEBHOOK_URL")
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    if dry_run:
        print("[dry-run] wecom payload:", json.dumps(payload, ensure_ascii=False)[:300])
        return True
    if not webhook:
        print("[warn] WECOM_WEBHOOK_URL 未配置，跳过企微推送")
        return False
    req = urllib.request.Request(
        webhook,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        if body.get("errcode") != 0:
            print(f"[warn] wecom errcode={body.get('errcode')} errmsg={body.get('errmsg')}")
            return False
        return True
    except Exception as exc:  # noqa: BLE001 - 通知失败不影响既定状态
        print(f"[warn] wecom send failed: {exc}")
        return False


def notify_site(s3, bucket: str, gh: GitHub, job_id: str, site: dict, cooldown_hours: float, dry_run: bool) -> str:
    site_key = site["site_key"]
    fp = site["fingerprint"]
    label = env("ALERT_LABEL", "edge-alert")
    issues = gh.open_issues(site_key)
    issue = issues[0] if issues else None
    event = None
    issue_url = issue.get("html_url") if issue else None

    if site["status"] == "ALERT":
        if issue is None:
            gh.ensure_label(label)
            gh.ensure_label(f"site:{site_key}", "1d76db")
            title = f"[edge-alert] {site_key} {site['highest_severity']} {site['anomalies'][0]['key']}"
            code, created = gh.request(
                "POST",
                f"/repos/{gh.repo}/issues",
                {"title": title, "body": issue_body(site, job_id), "labels": [label, f"site:{site_key}"]},
            )
            if code not in (200, 201):
                print(f"[warn] create issue failed: {code} {str(created)[:200]}")
                return "issue_create_failed"
            event = "alert"
            issue_url = created.get("html_url") or issue_url
            action = "issue_created"
        else:
            comments = gh.comments(issue["number"])
            prev_fp = last_alert_fp(issue, comments)
            updated = parse_utc(issue.get("updated_at"))
            within = updated is not None and (datetime.now(timezone.utc) - updated) < timedelta(hours=cooldown_hours)
            if prev_fp == fp and within:
                print(f"[info] {site_key} same fp={fp} within cooldown ({cooldown_hours}h), issue #{issue['number']} silent")
                return f"silent:issue#{issue['number']}"
            if has_job_marker(comments, job_id):
                action = "comment_deduped"
            else:
                code, _ = gh.request(
                    "POST",
                    f"/repos/{gh.repo}/issues/{issue['number']}/comments",
                    {"body": comment_body("alert", site, job_id)},
                )
                if code not in (200, 201):
                    print(f"[warn] comment failed: {code}")
                    return "comment_failed"
                action = "issue_commented"
            event = "alert"
    else:
        if issue is None:
            return "none"
        comments = gh.comments(issue["number"])
        if has_job_marker(comments, job_id):
            action = "recovery_deduped"
        else:
            code, _ = gh.request(
                "POST",
                f"/repos/{gh.repo}/issues/{issue['number']}/comments",
                {"body": comment_body("recovery", site, job_id)},
            )
            if code not in (200, 201):
                print(f"[warn] recovery comment failed: {code}")
                return "recovery_comment_failed"
            code, _ = gh.request("PATCH", f"/repos/{gh.repo}/issues/{issue['number']}", {"state": "closed"})
            if code not in (200, 201):
                print(f"[warn] close issue failed: {code}")
            action = "issue_closed"
        event = "recovery"

    if event is None:
        return action

    marker_key = f"jobs/{job_id}/notify/{event}-{site_key}-{fp}.json"
    if get_text(s3, bucket, marker_key) is not None:
        print(f"[info] notify marker exists, skip wecom: {marker_key}")
    else:
        ok = send_wecom(wecom_content(event, site, job_id, issue_url), dry_run=dry_run)
        if ok and not dry_run:
            put_json(s3, bucket, marker_key, {"event": event, "site_key": site_key, "fp": fp, "sent_at_utc": now_iso(), "issue_url": issue_url})
    return action


# ----------------------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description="v2 alert: layer1 rules + issue/wecom notify")
    parser.add_argument("--job-id", default=env("JOB_ID"))
    parser.add_argument("--dry-run", action="store_true", help="只判定并打印，不写 R2、不建 issue、不发企微")
    args = parser.parse_args()

    job_id = (args.job_id or "").strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    max_age = int(env("ALERT_MAX_AGE_MINUTES", "120") or "120")
    cooldown = float(env("ALERT_COOLDOWN_HOURS", "6") or "6")
    dry_run = bool(args.dry_run or env("DRY_RUN") == "true")
    s3 = r2_client()

    request = get_json(s3, bucket, f"jobs/{job_id}/request.json")
    if request is None:
        raise SystemExit(f"request.json not found: jobs/{job_id}/request.json")
    status = get_json(s3, bucket, f"jobs/{job_id}/status.json") or {}
    if str(status.get("status", "")).startswith("failed:probe"):
        print(f"[skip] job {job_id} status={status.get('status')}, probe failed, no alert")
        return 0
    raw = get_text(s3, bucket, f"jobs/{job_id}/snapshots.jsonl")
    if raw is None and str(status.get("status", "")) in ("submitted", "probing"):
        print(f"[skip] job {job_id} not probed yet")
        return 0

    lines = []
    for idx, line in enumerate((raw or "").splitlines(), 1):
        if not line.strip():
            continue
        try:
            lines.append(json.loads(line))
        except json.JSONDecodeError:
            lines.append({"provider": "?", "domain_label": "", "probe_timestamp_utc": None, "_parse_error": f"line {idx}"})

    now = datetime.now(timezone.utc)
    sites = []
    for group in request.get("groups") or []:
        site_key = str(group.get("group_id") or "")
        site_lines = [ln for ln in lines if str(ln.get("group_id") or "") == site_key]
        bad = [ln for ln in site_lines if ln.get("provider") == "?"]
        if bad:
            site_lines = [ln for ln in site_lines if ln.get("provider") != "?"]
            res = evaluate_site(site_key, group, site_lines, now, max_age)
            res["anomalies"].append(_anomaly("P1", "data:invalid_jsonl_line", "data", "snapshots.jsonl 存在无法解析的行", f"共 {len(bad)} 行"))
            res = _finish_site(site_key, parse_utc(res.get("probe_timestamp_utc")), res["anomalies"], res["notes"], res["targets"], res.get("observations"))
        else:
            res = evaluate_site(site_key, group, site_lines, now, max_age)
        sites.append(res)

    doc = {"job_id": job_id, "checked_at_utc": now_iso(now), "rule_set": "layer1", "sites": sites}
    if dry_run:
        print(json.dumps(doc, ensure_ascii=False, indent=2)[:3000])
        return 0
    put_json(s3, bucket, f"jobs/{job_id}/anomalies.json", doc)

    # 通知（issue 失败不阻断其它站点）
    token = env("GH_TOKEN") or env("GITHUB_TOKEN")
    repo = env("GITHUB_REPOSITORY")
    if not token or not repo:
        print("[warn] GH_TOKEN / GITHUB_REPOSITORY missing, skip issue/wecom notify")
        return 0
    gh = GitHub(token, repo, dry_run=dry_run)
    for site in sites:
        try:
            action = notify_site(s3, bucket, gh, job_id, site, cooldown, dry_run)
            print(f"[notify] {site['site_key']} status={site['status']} fp={site['fingerprint']} -> {action}")
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] notify {site['site_key']} error: {exc}")

    alert_n = sum(1 for s in sites if s["status"] == "ALERT")
    print(f"[ok] job {job_id}: sites={len(sites)} alert={alert_n} anomalies.json written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
