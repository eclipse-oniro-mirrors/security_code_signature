# code_signature · AI Agent Instructions

> **Target audience**: Coding agents (Codex / Claude Code / Copilot / other LLM tools) making changes, reviewing code, or debugging within OpenHarmony `base/security/code_signature`.  
> **This file is the top-level guide.** Subdirectory `AGENTS.md` files complement it, see [Where to look](#2-where-to-look-task-to-path).  
> **Before editing**: state the task category (from the §2 table), and declare the `standards/` chapters + rule IDs you will follow (§3.1.2), then start coding. This ensures maintainers can verify your reasoning.  
> **Before declaring done**: output the §9.3 Done-definition checklist with every item ticked or explicitly marked as not executed (with reason + repro command).

---

## 1. Project Overview

Code Signature is the OpenHarmony component that implements the code signing mechanism. It provides validity check and integrity protection for apps at runtime, preventing execution of malicious code on devices and tampering of app code by attackers. The project is structured in layers:

| Layer | Path | Responsibility |
| --- | --- | --- |
| **Interfaces (inner API)** | `interfaces/inner_api/{code_sign_utils,local_code_sign,code_sign_attr_utils,jit_code_sign,common}/` | Public C/C++ APIs: enforce code sign, local sign client, XPM attributes, JIT PAC signing, shared error codes |
| **Services (SA)** | `services/local_code_sign/` | `SystemAbility` 3507 (`local_code_sign`): HUKS-backed local signing, IPC stub, caller gating, delayed unload |
| **Services (native binary)** | `services/key_enable/` | `key_enable` Rust binary + FFI lib: certificate trust management, kernel `.fs-verity` keyring |
| **Utils** | `utils/` | ELF parsing, code sign block, fs-verity helpers, OpenSSL wrappers, PKCS7, DFX helpers |
| **Tests** | `test/{unittest,fuzztest}/` | Unit tests and fuzz tests |

**Language**: C++17 / Rust  ·  **Build**: GN / Ninja  ·  **Subsystem**: `security`  ·  **Component**: `@ohos/code_signature` (see `bundle.json`)

**Knowledge base**: 本仓在 SDD 各阶段（需求分析 / 设计 / 编码 / 验证）引用的详细知识库内容均来自 [abilitykit_sdd](https://gitcode.com/abilitykit_public/abilitykit_sdd)。执行具体要求前请确认该知识库已在本地存在；如不存在，则在代码仓同级目录执行 `git clone https://gitcode.com/abilitykit_public/abilitykit_sdd.git`，下文所有 `abilitykit_sdd/...` 路径均相对该克隆根目录（若本机已装 sdd-insight 镜像，同一套目录结构可直接使用）。该知识库已收录本仓专属规格（`specifications/security/code_signature/`）与概念总结（`summarys/security/code_signature_summarys.md`）。若知识库文档与本文档冲突，以知识库文档为准。

**本文件的分工**：本文档只保留**仓内特有**内容（目录、路由、高危红线、验证流程、Feature Flag）。凡是头文件或知识库已定义的契约，本文档只给指针、不复述，复述必然漂移（历史版本曾把错误码段范围与正值例外写漏）。详见 §7。

---

## 2. Where to look (task → path)

> **Before writing code, classify your task below, open the listed path(s) and any referenced sub-`AGENTS.md`.** Prefer the nearest (subdirectory) file over the top-level one.

| Task category | Open first | Sub-`AGENTS.md` |
| --- | --- | --- |
| Change public API or error codes | `interfaces/inner_api/common/include/errcode.h` + 对应模块头文件 | 无 |
| Change HAP installation signing enforcement（Enforce 族 / 多任务使能 / C 兼容 API） | `interfaces/inner_api/code_sign_utils/`（`code_sign_utils.h` / `code_sign_utils_in_c.h` / `code_sign_enable_multi_task.h` / `code_sign_helper.h`） | 无 |
| Change JIT code signing / PAC | `interfaces/inner_api/jit_code_sign/` | `interfaces/inner_api/jit_code_sign/AGENTS.md` |
| Change local signing service / SA 3507 | `services/local_code_sign/` + `sa_profile/3507.json` | `services/local_code_sign/AGENTS.md` |
| Change certificate trust / keyring (Rust) | `services/key_enable/` | `services/key_enable/AGENTS.md` |
| Change XPM / owner ID | `interfaces/inner_api/code_sign_attr_utils/include/code_sign_attr_utils.h` | 无 |
| Change build flags / dependencies | `code_signature.gni`, `BUILD.gn`, `bundle.json` | 无 |
| Device commands / on-device testing | §9 Verification Loop（含设备推送与执行命令）+ confirm the target is a test device | 无 |
| Add / change a capability or scenario (spec conflicts, missing contracts) | `abilitykit_sdd/specifications/security/code_signature/panorama.md` | KB §3.1.3 |
| Look up coding / memory / concurrency / security rules before coding | `abilitykit_sdd/standards` | KB §3.1.2 |
| Get domain concepts and architecture mental model | `abilitykit_sdd/summarys/security/code_signature_summarys.md` | KB §3.1.1 |
| Pick a tool for UT / device verification / review / PR | `abilitykit_sdd/suits` | KB §3.1.4 |

---

## 3. Knowledge Base & Routing

§3.1 索引外部知识库；§3.2 指向仓内子 `AGENTS.md`；§3.3 按术语定位事实来源。

### 3.1 Knowledge base index (`abilitykit_sdd`)

#### 3.1.1 Summarys: 领域概念与概述

**文档路径**：`abilitykit_sdd/summarys`（本仓必读：`summarys/security/code_signature_summarys.md`）

**文档内容**：代码签名的定位与职责（可信证书管理 / 代码签名使能 / 本地代码签名 / 代码属性设置，外加 JIT 代码签名）、五层架构、运行单元（`key_enable` 原生二进制、SA 3507、inner API 库）、内核边界（fs-verity / keyring / XPM / JIT-FORT / PAC）、关键类与上下游协作等基础概念；另含 `ability_summarys.md` / `bms_summarys.md` 供跨域问题参考。

**文档适用**：涉及本仓的任何问题、需求及业务讨论，均先读 `summarys/security/code_signature_summarys.md` 建立术语与架构心智模型。例如"新增一个 XXX 校验策略"时，先确认所属能力（`verify_policy`）与门控开关，再动手。

**SDD适用**：Define 阶段为主；Specify/Design 前用于补齐术语。

#### 3.1.2 Standards: 编码与设计规范

**文档路径**：`abilitykit_sdd/standards`

**文档内容**：通用编程元准则（哲学层 → 规范层 → 工程层 → 质量层）：`00-philosophy` / `01-coding-standards` / `02-memory-management` / `03-performance` / `04-architecture` / `05-concurrency` / `06-security` / `07-maintainability` / `09-errorcode-conventions`，以及附录 `appendix-a`~`appendix-e`。

**文档适用**：本仓所有 C++ 代码修改必须遵从上述 `00`~`07`、`09` 与附录规则；`services/key_enable/` 的 Rust 代码按等价原则参照执行（`cargo clippy` 为机械兜底）。注意：`08-constraints.md` 是面向 ability_runtime / ability_base / bundlemanager 的领域约束篇，本仓**仅作参考**，其不变量以本文档 §4 与本仓实际契约（`errcode.h`、SA 3507 IPC 码、内核 ioctl）为准。

**取用规则（禁止无边界通读）**：`standards/` 共 16 篇，按任务只读命中的篇目，通常 2~3 篇足够：

| 改动性质 | 必读篇目 |
| --- | --- |
| 任何代码改动 | `01-coding-standards`、`09-errorcode-conventions` |
| 内存 / 生命周期 / 智能指针 / RAII | `02-memory-management` |
| 锁 / 线程 / FFRT / 多任务线程池 / 回调 | `05-concurrency` |
| 热路径（安装期使能循环、SA IPC 每调用、JIT 指令循环） | `03-performance` |
| 新增类 / 接口 / 分层 / 依赖 | `04-architecture` |
| 权限校验 / 路径校验 / 证书链校验 / 日志脱敏 | `06-security` |
| 重命名 / 拆分 / 删除 / 模块整理 | `07-maintainability` |

**声明要求**：编码前须在实施说明或 PR 描述中写出所读篇目及引用的规则 ID（形如 `P9-2.3`、`P2-1.1`）。未声明，或引用的规则 ID 在 `standards/` 中不存在 → 视为未完成（见 §9.3）。

**SDD适用**：Design / Plan 阶段为主；Coding 前必须按上表读命中的篇目。

#### 3.1.3 Specifications: 模块场景与特性规格

**文档路径**：`abilitykit_sdd/specifications/security/code_signature`（入口 `panorama.md`，分层 `0_concepts` / `1_modules` / `2_capabilities` / `3_scenarios` / `4_crosscutting`）

**文档内容**：1 个模块（代码签名管理 `code_sign_management`）、7 个能力（`sign_enable` / `cert_trust` / `local_sign` / `code_attr` / `jit_sign` / `verify_policy` / `dfx`）、30 个场景（enable / check / cert / local_sign / attr / jit / c_api 七族）、5 份横切契约（`security_model` / `errorcode_contract` / `compatibility_policy` / `performance_budget` / `dfx_contract`）。规格建立了 `proposal AC → scenario → capability → code` 的可追溯链路。

**文档适用**：新增或调整能力/场景前，先读 `panorama.md` 定位受影响的 capability 与 scenario，确认不与既有规格冲突；若是对原有模块/场景/特性的调整，需与用户交互明确变更点。一旦 `specifications` 内容发生变更（新增、删除或调整），必须以当前用户身份向 abilitykit_sdd 代码仓按原有格式提交变更，并推送到远端请求 Committer 合入。

**SDD适用**：Specify / Design 阶段为主；Check 时用于回归比对。

#### 3.1.4 Suits: 研发工具套件

**文档路径**：`abilitykit_sdd/suits`

**文档内容**：`codecheck`（代码检视）、`ohos-innerapi-ut-gen`（InnerAPI UT 生成，本仓无 NAPI/TS 层，适配度最高）、`simulator_use`（编译 / 烧录 / UT + XTS）、`atomgit-fork-pr-workflow`（提交与 PR）、`ohos-spec-review`（规格对照源码检视）、`kb-batch-spec-gen`、`ohos-hap-gen`、`sdd-suitcase-evaluation`。

**文档适用**：编码完成后的 UT 补充、系统验证、代码检视与提交各阶段按需调用对应 skill。本仓对外是 C++/Rust inner API，补 UT 优先 `ohos-innerapi-ut-gen`，设备验证优先 `simulator_use`，检视优先 `codecheck`。

**SDD适用**：Plan 之后的 Implement / Verify / Review / Commit 阶段。

### 3.2 Path-based routing

Before editing files under the following directories, read their sub-`AGENTS.md` (or the relevant section of this file if none exists):

| Path | Sub-`AGENTS.md` exists? |
| --- | --- |
| `services/key_enable/` | ✅ `services/key_enable/AGENTS.md` |
| `services/local_code_sign/` | ✅ `services/local_code_sign/AGENTS.md` |
| `interfaces/inner_api/jit_code_sign/` | ✅ `interfaces/inner_api/jit_code_sign/AGENTS.md` |
| `interfaces/inner_api/code_sign_utils/` | 无（用 §2 表定位头文件） |
| `interfaces/inner_api/local_code_sign/` | 无 |
| `interfaces/inner_api/code_sign_attr_utils/` | 无 |
| `utils/` | 无 |
| `test/` | 无 |

> **Rule: subdirectory first, then top-level.** If a subdirectory has no `AGENTS.md`, read the headers listed in the §2 table.

### 3.3 Vocabulary-based routing

> 下表只做**术语 → 事实来源**定位，不复述取值（取值以来源定义为准）。

| Term / abbreviation | 事实来源 | Use when |
| --- | --- | --- |
| fs-verity（使能 / 支持性 / 不可逆） | `code_sign_utils.cpp`（ioctl 下发）· KB `2_capabilities/sign_enable.md`、`0_concepts/code_sign_concepts.md` | 改使能链或内核交互 |
| code sign block（HAP 块 / ELF v1 / v2） | `utils/include/code_sign_block.h`、`elf_code_sign_block{,_v1}.h` · KB `0_concepts/code_sign_concepts.md`、`4_crosscutting/compatibility_policy.md` | 改签名块解析 |
| ownerId / pluginId | `code_sign_attr_utils.h`、`code_sign_enable_multi_task.cpp` · KB `2_capabilities/code_attr.md`、`4_crosscutting/security_model.md`（`#pluginid-verify`） | 改归属标识校验 |
| profile（p7b） | `code_sign_utils.cpp`（VerifyProfileByP7bBlock / ParseHapProfile）· KB `2_capabilities/cert_trust.md` | 改信任授予 / 撤销 |
| XPM / JIT-FORT | `code_sign_attr_utils.h` · KB `2_capabilities/code_attr.md` | 改内存属性与区域 |
| PAC / JIT 签名 | `jit_code_signer.h`、`jit_buffer_integrity.h` · KB `2_capabilities/jit_sign.md` | 改 JIT 签名链路 |
| CertPathInfo | `code_sign_utils.h` · KB `3_scenarios/cert/enable_key_cert_path.md` | 改证书路径直通 |
| SA 3507 / `LocalCodeSignStub` | `local_code_sign_service.cpp`、`local_code_sign_stub.cpp`、`sa_profile/3507.json` · KB `2_capabilities/local_sign.md`、`3_scenarios/local_sign/local_sign_sa_lifecycle.md` | 改服务端 / IPC |
| 错误码（`CS_*`） | `interfaces/inner_api/common/include/errcode.h` · KB `4_crosscutting/errorcode_contract.md`（`#ec-*`） | 新增 / 引用错误码 |
| DFX 事件（`CS_*`） | `hisysevent.yaml` · KB `4_crosscutting/dfx_contract.md`（`#ev-*`） | 改事件上报 |
| key_enable / `.fs-verity` keyring | `services/key_enable/src/*.rs` · KB `2_capabilities/cert_trust.md` | 改证书信任管理 |
| permissive 模式 | `code_sign_utils.cpp`（InPermissiveMode）· KB `2_capabilities/verify_policy.md` | 改校验策略 |
| HUKS / SAMGR / HISYSEVENT / HITRACE | 外部部件仓（`//base/security/huks/`、`//base/system-samgr/`、`//base/hiviewdfx/hisysevent/`、`//base/hiviewdfx/hitrace/`） | 外部依赖问题 |

---

## 4. Do not / Ask before (high-risk operations)

> These items reflect **real incidents or easily triggered destructive changes** in this repository. Do not bypass them without maintainer confirmation.

### 4.1 Do not (without upgrade confirmation)

- Do **not** modify `LocalCodeSignStub` IPC fields, the SA ID (3507), or the IPC codes (1 / 2 / 3): these are cross-process contracts, changes break all callers.
- Do **not** add, delete, or rename error codes already defined in `errcode.h`, and do **not** change the numeric value or semantics of existing codes: public API contract. New codes append at the end of their group only.
- Do **not** modify the magic number, version, or field offsets of ELF Code Signature Block v1; v2 parsing must stay behind the `code_signature_support_binary_enable` gate.
- Do **not** change the fs-verity ioctl ABI (`FS_IOC_ENABLE_VERITY` / `FS_IOC_ENABLE_CODE_SIGN` argument layout, `cs_version` semantics): contract with the kernel.
- Do **not** bypass the fs-verity enablement checks in `EnforceCodeSignForApp` / `EnforceCodeSignForFile`: fs-verity is irreversible once enabled.
- Do **not** silently write certificates to `/data/service/el1/public/certificate/` or revoke device certificates in HUKS.
- Do **not** change the `.fs-verity` kernel keyring keyid or description in `key_enable`: they must remain stable for fd reuse.
- Do **not** widen the SELinux caller gates in `permission_utils.cpp`（certificate / sign caller whitelists）without security review.
- Do **not** delete or rename event IDs defined in `hisysevent.yaml`; do not remove HITRACE trace points without notifying the DFX module owner.
- Do **not** break the `repr(C)` layout across the Rust ↔ C++ FFI boundary (`rust_interface.h`): adding fields must not shift existing offsets.
- `bundle.json` and `sa_profile/3507.json` are typically generated by the build/packaging system: confirm the source before editing.

### 4.2 Ask before (escalate to maintainers before starting)

- Adding or deleting owner ID types (SYSTEM / APP / DEBUG / PLUGIN): must align with the XPM kernel side.
- Changing public API function signatures, parameter semantics, or return value contracts: coordinate with all callers.
- Changing PKCS7 / OpenSSL certificate chain verification policy: requires security review.
- Changing the Rust ↔ C++ FFI boundary (new FFI functions, modifying `rust_interface.h`): requires ABI review.
- Changing Feature Flag defaults (`code_signature.gni` or `bundle.json#features`): affects all build products.
- Changing the SA ID (3507) or `bundle.json#component.name`: cross-subsystem contract.
- Changing kernel ioctl commands (fs-verity / XPM) or JIT-FORT prctl options: couples with kernel and SELinux policy files.
- Changing certificate trust roots (preset cert paths, HUKS attest configuration): requires security review.
- Adjusting XPM `InitXpm*` behavior or JIT-FORT flags: coordinate with the runtime / kernel team.
- Running `hdc file send` / `hdc shell /data/test/...` on a physical device: confirm the target is a test device.

### 4.3 Module invariants

- **code_sign_utils**: fs-verity must verify kernel support before enabling; signature parsing failures must not silently fall through; all error codes centrally defined in `errcode.h`.
- **local_code_sign_service**: SELinux caller check is required before every signing operation; if HUKS certificate retrieval fails, do not generate a substitute certificate locally.
- **local_code_sign_client pitfall**: never hold `proxyMutex_` across IPC — the proxy IPCs are `TF_SYNC` with no wait-time bound, so a hung/frozen SA 3507 would pin the lock and block the death recipient plus every code-sign caller in the process. Copy the proxy `sptr` under the lock, release it, then call; in `StartSA`, `LoadSystemAbility` (samgr IPC) also runs before the lock is taken.
- **key_enable (Rust)**: only trust certificate chains from HUKS or `/data/service/el1/public/certificate/`; the `.fs-verity` keyring keyid must remain persistent and stable.
- **jit_code_sign**: `pacga` must only run on arm64 when `jit_code_sign_enable` is true; `PacSignContext` salt must not be reused across processes.
- **code_sign_attr_utils**: `InitXpm*` may be called at most once per process; owner ID must be one of the registered types.

---

## 5. Basic Information

| Attribute | Value |
| --- | --- |
| Repository | `base/security/code_signature` |
| Published name | `@ohos/code_signature` (`bundle.json#name`) |
| Subsystem | `security` |
| Component | `code_signature` |
| SystemAbility | SA 3507 (`local_code_sign`, ondemand, run-on-create) |
| Adapted system type | `standard` |
| ROM / RAM | `1024KB` / `2048KB` |
| Primary language | C++17 / Rust |
| Build system | GN / Ninja |
| Feature flags | 8 entries in `code_signature.gni` (5 mirrored in `bundle.json#features`), see §8 |

---

## 6. Directory Structure

```
code_signature/
├── interfaces/                    # Interface layer (inner API)
│   └── inner_api/
│       ├── code_sign_utils/       # Enforce 族使能 API + C 兼容 API
│       │                          #   (code_sign_utils.h / code_sign_utils_in_c.h /
│       │                          #    code_sign_enable_multi_task.h / code_sign_helper.h)
│       ├── code_sign_attr_utils/  # XPM / ownerId 属性 API (code_sign_attr_utils.h)
│       ├── local_code_sign/       # 本地签名客户端 (local_code_sign_kit.h / client / proxy)
│       ├── jit_code_sign/         # JIT PAC 签名 (jit_code_signer.h / jit_buffer_integrity.h)
│       │                          #   → interfaces/inner_api/jit_code_sign/AGENTS.md
│       └── common/                # 共享错误码 (errcode.h)
├── services/                      # Service layer
│   ├── local_code_sign/           # SA 3507 本地签名服务 → services/local_code_sign/AGENTS.md
│   │   └── sa_profile/3507.json  # SA 注册配置
│   └── key_enable/                # 证书信任管理 (Rust + C++ FFI) → services/key_enable/AGENTS.md
│       └── cfg/                   # init 配置 (enable_xpm/level1~level5、disable_xpm)
├── utils/                         # ELF 解析 / 签名块 / fs-verity / OpenSSL / PKCS7 / DFX 助手
├── test/
│   ├── unittest/                  # 单元测试 (unittest_group)
│   └── fuzztest/                  # Fuzz 测试 (local_code_sign_stub)
├── BUILD.gn                       # 构建入口 (group "subcomponents")
├── code_signature.gni             # 构建参数与特性开关 (declare_args 8 项)
├── bundle.json                    # 部件元数据
└── README.md                      # 部件文档
```

---

## 7. Source of truth (本文件不复述)

> 接口签名、错误码、枚举值、限值、生命周期流程、DFX 事件字段**均不在本文件复述**。需要细节时按下表打开来源定义；代码与知识库不一致时以代码为准，并同步修正知识库规格。改动契约时须三处同步：**头文件 → KB 规格 → 引用它的场景文件**。

| 需要确认的事实 | 代码来源 | 规格（`abilitykit_sdd/specifications/security/code_signature/...`） |
| --- | --- | --- |
| inner API 签名与调用形态（Enforce 族 / EnableKey 族 / InitLocalCertificate / SignLocalCode / InitXpm / JIT / C API） | `interfaces/inner_api/*/include/*.h` | `panorama.md` API 锚点表、`3_scenarios/<族>/*.md` |
| 错误码（8 组枚举、码值与触发点） | `interfaces/inner_api/common/include/errcode.h` | `4_crosscutting/errorcode_contract.md`（`#ec-*`） |
| DFX 事件与字段（CODE_SIGN 域事件 + hitrace） | `hisysevent.yaml`、`cs_hisysevent` / `cs_hitrace` | `4_crosscutting/dfx_contract.md`（`#ev-*`） |
| 限值与超时（使能超时 / SA 加载 / ownerId 长度 / 线程数等） | `code_sign_enable_multi_task.cpp`、`local_code_sign_client.cpp`、`local_sign_key.cpp` 等常量 | `4_crosscutting/performance_budget.md`（`#limit-*`） |
| 能力契约（7 能力操作矩阵） | 对应模块源码 | `2_capabilities/*.md` |
| 特性开关矩阵与编译门控（SUPPORT_BINARY_ENABLE / arm64 PAC / permissive） | `code_signature.gni`、源文件编译门 | `4_crosscutting/compatibility_policy.md` |
| 安全模型（SA 调用方门 / keyring restrict / 信任根 / 企业闸门） | `permission_utils.cpp`、`services/key_enable/src/*.rs` | `4_crosscutting/security_model.md`（`#caller-gate` / `#pluginid-verify` / `#enterprise-gate`） |
| 兼容性原则（枚举冻结 / C API 包装 / v2 门控） | `errcode.h`、`code_sign_utils_in_c.h` | `4_crosscutting/compatibility_policy.md` |
| SA 3507 生命周期与 IPC 码 | `local_code_sign_service.cpp`、`local_code_sign_stub.cpp`、`local_code_sign_ipc_interface_code.h` | `2_capabilities/local_sign.md`、`3_scenarios/local_sign/local_sign_sa_lifecycle.md` |
| 领域概念（fs-verity / 签名块 / ownerId / profile / XPM / PAC） | 对应头文件与实现 | `0_concepts/code_sign_concepts.md`、`summarys/security/code_signature_summarys.md` |

---

## 8. Feature Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `code_signature_support_openharmony_ca` | `true` | Support OpenHarmony CA certificates |
| `code_signature_support_oh_code_sign` | `false` | Enable OH code signing (upstream gate for JIT and several checks) |
| `code_signature_enable_xpm_mode` | `0` | XPM mode level (0 = disabled) |
| `code_signature_support_oh_release_app` | `false` | Support release app signing |
| `code_signature_support_app_allow_list` | `false` | Enable app allow list |
| `code_signature_screenlock_mgr_enable` | `false`（theme_screenlock_mgr 部件存在时自动 `true`） | Screenlock manager integration |
| `code_signature_support_binary_enable` | `false` | ELF Code Signature Block v2 与 CertPathInfo / 证书 SN 维度接口门控 |
| `jit_code_sign_enable` | `false`（arm64 且 `code_signature_support_oh_code_sign=true` 且非模拟器时自动 `true`） | JIT PAC 签名 |

> Defaults 定义在 `code_signature.gni`（declare_args 8 项）；`bundle.json#features` 镜像其中 5 项，两者必须一致，冲突时以 `bundle.json` 为准并回改 `.gni`。部分开关存在自动启用规则，验证时以目标构建的解析值为准，不能只看源码默认值。开关矩阵与编译门控详见 KB `4_crosscutting/compatibility_policy.md`。

---

## 9. Verification Loop

> **You must run the checks in this section before declaring "Done".** List any failures explicitly, do not silently ignore them.

### 9.1 Minimum checks (every change)

```bash
# Build component (group "subcomponents", see BUILD.gn)
./build.sh --product-name {product_name} --build-target base/security/code_signature:subcomponents

# Build all tests (unittest_group + fuzztest_group)
./build.sh --product-name {product_name} --build-target base/security/code_signature/test:testgroup

# Independent build alternative
hb build code_signature -i
hb build code_signature -t

# Rust lint (key_enable submodule)
cd services/key_enable && cargo fmt --check
cd services/key_enable && cargo clippy --all-targets -- -D warnings
```

> If the formatter or `cargo` toolchains are unavailable, explicitly note "lint skipped" in the Final Response.

### 9.2 Task-specific checks

| Change path / type | Extra validation |
| --- | --- |
| `interfaces/inner_api/code_sign_utils/` | Run `code_sign_utils_unittest`（改 C API 另跑 `code_sign_utils_in_c_unittest`）；有条件时用 abi-dumper / abi-compliance-checker 比对 SDK ABI，工具缺失则注明 "ABI check skipped" |
| `interfaces/inner_api/local_code_sign/` | Run `local_code_sign_unittest` |
| `interfaces/inner_api/code_sign_attr_utils/` | Run `code_sign_attr_utils_unittest` |
| `interfaces/inner_api/jit_code_sign/` | Run `jit_code_sign_unittest`（PAC 仅 arm64 生效，x86 构建须注明未验证） |
| `services/local_code_sign/` | Run `local_code_sign_unittest` + fuzz（`test/fuzztest/local_code_sign_stub/`） |
| `services/key_enable/`（Rust） | Run `rust_key_enable_unittest` + `cargo fmt --check` / `cargo clippy` |
| `utils/`（签名块解析） | Run `sign_and_enforce_unittest`、`enable_verity_ioctl_unittest` |
| `errcode.h` | 跑全量 `testgroup`，并同步 KB `errorcode_contract.md` |
| `hisysevent.yaml` / DFX 代码 | 验证事件上报路径，并同步 KB `dfx_contract.md` |
| Feature Flag / `bundle.json` | 至少 2 个产品构建比对（如 `rk3568`、`phone`） |

On-device execution (confirm the target is a **test device** first):

```bash
# Test binaries: out/{product}/tests/{unittest,fuzztest}/code_signature/code_signature/
hdc shell mkdir -p /data/test
hdc file send out/{product}/tests/unittest/code_signature/code_signature/* /data/test/
hdc shell "cd /data/test && for test in *_unittest; do ./\$test; done"
```

### 9.3 Done definition

- [ ] Build passes（`subcomponents` + `testgroup`）
- [ ] All relevant module UT tests PASS（Rust 改动必须含 `rust_key_enable_unittest`）
- [ ] 编码前声明所读 `standards/` 篇目，并至少引用一条相关规则 ID（如 `P9-2.3`）；缺声明或规则 ID 在 `standards/` 中查不到 → 视为未完成
- [ ] If public API / error code / SA IPC changed: PR description includes **Public API Impact**（签名 / 枚举值 / IPC 字段变更）and maintainer confirmation
- [ ] 若改动触及接口 / 错误码 / 限值 / DFX：PR 描述列出所引用的契约锚点（`#ec-*` / `#ev-*` / `#limit-*` / `#caller-gate` 等），且每个锚点都能在 `abilitykit_sdd` 规格中解析到
- [ ] Affected nested `AGENTS.md` files have been updated to stay in sync
- [ ] Lint commands run, or explicitly noted as skipped in the Final Response

### 9.4 Fallback (when validation cannot be run)

Your final response **must explicitly state**:

1. **Which** checks were **not executed** (e.g. specific product build missing, device-level runtime validation not performed).
2. **Why**: build-machine limitation, environment dependency, product matrix gap (not "the change is small").
3. **Minimum repro command**: a copy-pasteable `./build.sh --build-target` line for the maintainer to run on their machine.

> Missing these items means the PR/reply is considered **incomplete**.

---

## 10. Subordinate AGENTS.md Files

Three sub-`AGENTS.md` files exist in this repository. Read them before entering their directories:

- `services/local_code_sign/AGENTS.md`: SA 3507 service layer (IPC stub, caller gating, HUKS key management, delayed unload) implementation details.
- `services/key_enable/AGENTS.md`: key_enable Rust service (certificate trust, kernel keyring, FFI boundary) implementation details.
- `interfaces/inner_api/jit_code_sign/AGENTS.md`: JIT code signing module (PAC instructions, signer context, buffer integrity) details.

Subordinate files may supplement implementation details not covered here, but **must not conflict** with the §4 Do not or §9 Verification sections. If a conflict arises, this file takes precedence, notify the maintainer.

---

## 11. Version History

| Version | Date | Changes | Maintainer |
| --- | --- | --- | --- |
| v3.0 | 2026-12-24 | Rewrite mirroring `sandbox_manager/AGENTS.md`: added `abilitykit_sdd` knowledge base index (§3.1 Summarys / Standards / Specifications / Suits) and KB rows in the §2 task table; removed content now owned by headers or the KB (API reference tables, error-code tables and category ranges, module key-function lists, architecture diagram, known pitfalls) and replaced them with the §7 source-of-truth pointer table; added task-routed `standards/` reading table (§3.1.2) plus two Done-definition gates: rule-ID declaration and contract-anchor citation (§9.3); build targets verified against BUILD.gn (`subcomponents` / `test:testgroup`). | AI Assistant |
| v2.0 | 2026-07-10 | Prior full English guide: directory structure, module descriptions, API reference, error-code reference, constraints, build and test commands. | AI Assistant |
