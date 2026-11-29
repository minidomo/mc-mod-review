# Minecraft mod security reviewer

An offline, static security review of Minecraft mod jars: what a mod does, and whether it is safe to put in a mods folder.

## Inputs

**Mod jar**:
The file under review: a Minecraft mod or server plugin, as a player would drop it into a mods or plugins folder.
_Avoid_: plugin, archive, artifact

**Nested jar**:
A jar packed inside a **Mod jar** (or inside another **Nested jar**), usually a bundled library.
_Avoid_: jar-in-jar, nested archive

**Workspace**:
The folder a **Review** runs in; it holds the **Mod jars** and the **Reports**.
_Avoid_: project, sandbox

## Review

**Review**:
The whole examination of one **Mod jar**, ending in a **Report**.
_Avoid_: audit, analysis, check

**Scan**:
The pattern-matching step of a **Review**, which produces **Hits**.
_Avoid_: review, analysis

**Hit**:
Text in a **Mod jar** that matches a pattern rule; a lead to investigate, not evidence by itself.
_Avoid_: match, alert, finding

**Category**:
The kind of behaviour a pattern rule looks for, such as network access or token theft.
_Avoid_: rule type, tag

**Severity**:
How dangerous a **Hit** or **Finding** would be if confirmed: CRITICAL, HIGH, MEDIUM, LOW or INFO.
_Avoid_: risk level, priority

**Finding**:
Behaviour of the **Mod jar** backed by the code that does it, with its location.
_Avoid_: issue, hit

**Report**:
The written result of a **Review**: **Verdict**, confidence, **Findings** and data flows.
_Avoid_: summary, output

**Verdict**:
The one-label conclusion of a **Report**: MALICIOUS, SUSPICIOUS, CAUTION or NO ISSUES FOUND.
_Avoid_: rating, score, result

## Safety

**Guard**:
The gate that allows or blocks every action the reviewing agent takes during a **Review**.
_Avoid_: filter, sandbox, firewall
