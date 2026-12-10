# Airbench 台架二进制取证

Airbench 为地面台架的处理器采样提供离线复核。它把已登记的 ELF 构建与运行时可执行映射关联，解释每个阶段观察到的函数和证据缺口，并保留可重放的案件修订。台架采集程序由使用者提供。本仓库的自主协作程序仅加载自建库，从自己的进程读取映射，并为离线验收提供真实地址。样本权重用于构造可核对的对比工况。

## 运行

使用 Linux x86_64、Node.js 24.22.2 和 npm 11.19.1。生产入口只依赖 Node.js 内置模块。测试和验收还使用实验室镜像中预装的 Clang 14.0.6 及链接器编译合成夹具。

```sh
npm test
npm run build
npm run acceptance
npm run acceptance:container
node bin/airbench.js --help
```

`npm run acceptance:container` 用 Clang 编译导航滤波与地面状态显示两个真实组件，打包成同页相邻、链接地址相同的只读容器，走通登记、提交、查询、回放、固定修订核对和同构同名换件拒绝的完整链路。

日常操作先通过 `register` 登记自有 ELF，并将返回的 SHA-256 填入捕获的映射记录。用 `commit` 提交已封存的捕获及阶段策略，新案件的预期修订号填 0。二进制补齐后可以同一捕获重新提交，预期修订号填当前修订。相同输入、策略与归因结果的重试返回同一收据。竞争写入者以同一修订开始时，不同内容最多有一份成为下一版。修订沿用该案件最初的运行号及发行版号。

`show` 查看复核结论，`inspect` 查看函数身份、来源与证据实例。对某一修订，`trace` 按捕获序号查看至多 128 条记录、窗口前后的映射状态及窗口内采样的完整归因解释。序号从 1 开始，首尾均包含。`replay` 用该版原始捕获、策略和当时的可用构建逐字节校验归因与复核结果。`compare` 需要给出两个案件各自的确定修订号。`history` 返回收据链。

案件目录应位于本地支持原子硬链接的文件系统并由实验室限制访问。回执与对象指纹可检出部分篡改和丢失。需要抵抗设备所有者改写整套案件时，应另行保管可信收据指纹。捕获含运行时地址，证据目录只供获授权的本地工程人员访问。

## 捕获格式

输入为 UTF-8 NDJSON，每行一条记录，包含末尾换行。捕获限制为 24 MiB、50,000 条事件、每行 64 KiB。首行为 `capture`，字段如下。

| 字段 | 含义 |
| --- | --- |
| `schema` | 版本 1 |
| `run`、`release` | 运行标识和发行版标识 |
| `rig`、`workload` | 台架和负载标识 |
| `arch` | `x86_64` 或 `aarch64` |
| `pageSize` | 捕获端页大小，可为 4096、16384 或 65536 字节 |
| `periodNs` | 标称采样周期，纳秒 |
| `phases` | 按顺序列出的 `{id, profile}`，阶段 ID 唯一，profile 表示可供对比的具体工况 |

事件包含 `kind` 和从 1 连续递增的 `seq`，其余字段由记录类型决定。

| 类型 | 附加字段及约定 |
| --- | --- |
| `begin`、`end` | `phase`。每个阶段按声明顺序有一对边界，阶段之间不重叠 |
| `snapshot` | `mappings`。当前所有可执行映射，至多 256 项 |
| `map` | `mapping`。新增区间不得与仍活跃的区间重叠 |
| `unmap` | `id`。从当前清单移除映射，可在移除后重用 ID 与地址 |
| `sample` | `weight` 是代表的样本数量，1 到 10000。 `frames` 含 1 到 16 个 `{pc, role}`，首帧角色为 `pc`，其余为 `return` |
| `gap` | `lostSamples`。记录已知丢失样本数量，阶段外为 0。清除不再可信的映射，后续显式加载可证明单个区间，完整快照恢复整体清单 |
| `seal` | `samples`、`lostSamples` 分别与整份捕获已见和丢失权重一致。封存后不可追加 |

映射字段为 `id`、`start`、`end`、`offset`、`image`。地址和文件偏移用规范小写十六进制字符串，映射首尾和偏移按页对齐，结束地址不含在区间中。独立 ELF 映射的 `image` 为完整 ELF 字节的 SHA-256；容器窗口映射的 `image` 为整个只读容器文件的 SHA-256，装载窗口算术不变，成员认定见下文“容器原档与成员边界”。归因支持所列架构的小端 ELF64 可执行文件和共享对象。可执行文件段决定可归因的文件页内范围，内存填充和无尺寸函数会保留为未归因。返回地址查询其前一字节，原始地址与查询地址都可复查。输入中的库从不加载到取证进程。运行或构建标识及 GNU Build ID 均保留独立语义。

## 复核策略与比较

策略是版本 1 的 JSON 对象，字段为 `schema`、`id` 和 `phases`。每个阶段规则用 `phase` 对应捕获阶段，带最小采样权重 `minObserved`、最高丢失比率 `maxLostBp`、最高未归因叶子比率 `maxUnknownBp`、最低完整栈比率 `minCompleteStackBp`，以及被关注的函数列表 `watch`。每个关注项包含 `symbol`、`maxShareBp` 和 `maxIncreaseBp`。比率以基点表示，1 个基点等于 0.01 个百分点。

丢失率以观测加丢失为基数。未归因叶子率和完整栈率以观测为基数。函数占比的最低值只计已归因的权重，最高值还考虑其余未归因和丢失样本均可能属于该函数。同名而有多个已观测函数身份时，该关注项出现歧义。覆盖不足或关注占比不确定时结论为 `hold`。证据充足且可证明超限时为 `fail`。阶段全部通过时才给案件 `pass`。比较需要不同运行、不同发行版与相同的台架、负载、架构、页大小、采样周期、阶段顺序和策略文件字节。具体阶段还要求相同工况及可以使用的复核证据。版本差值以各自的观察与丢失权重计算范围，只有整个范围都超过阈值才判为回归。

## 容器原档与成员边界

装配线可以把导航滤波、地面状态显示等多个部件打包进同一个只读容器文件。台架加载器直接 `mmap` 容器的一段文件，因此捕获里的一条映射只描述**装载窗口**：`start/end` 是运行时区间，`offset` 是窗口起点在容器文件中的偏移，`image` 是容器整文件的 SHA-256。成员本身不是独立登记的 ELF：成员边界由随原档交付的**外部成员边界凭据**（UTF-8 JSON，版本 1）声明。Airbench 不按拆包文件名或成员名挑选文件，而是把“实际映射字节范围 × 凭据边界 × 容器内真实 ELF 字节”三者交叉核验后认定候选成员。

边界凭据格式：

| 字段 | 含义 |
| --- | --- |
| `schema` | 固定 `1` |
| `id` | 凭据标识，小写标识符 |
| `container` | 凭据承诺的容器整文件 SHA-256，必须与登记的容器字节一致 |
| `pageSize` | `4096`、`16384` 或 `65536` |
| `members` | 1 到 64 个边界条目；同名成员允许重复出现，身份以字节范围和摘要为准 |
| `members[].name` | 成员名（小写标识符，可含 `-`/`_`），如 `nav-filter` |
| `members[].offset`、`members[].length` | 成员 ELF 字节在容器内的半开范围，规范小写十六进制；`offset+length` 不得越界 |
| `members[].digest` | 该成员确切字节的 SHA-256 |
| `members[].role` | 可选的可读角色说明 |

登记与查询命令：

```sh
node bin/airbench.js --vault D register-container CONTAINER BOUNDARIES
node bin/airbench.js --vault D register-bundle DOSSIER_DIRECTORY
node bin/airbench.js --vault D commit CASE EXPECTED CAPTURE POLICY [BOUNDARIES ...]
node bin/airbench.js --vault D locate CASE REVISION 0xPC [SEQUENCE]
node bin/airbench.js --vault D check-container CASE REVISION CONTAINER BOUNDARIES
```

`register-bundle` 接收台架原档目录，按约定文件名自动发现 `container.img`/`container.bin`/`container` 之一与 `boundaries.json`/`boundary.json`/`members.json` 之一，再执行与 `register-container` 相同的核验和封存。

`register-container` 校验凭据结构及其 `container` 承诺，把容器存入 `objects/containers/<digest>`、凭据存入 `objects/boundaries/<digest>`，并在 `objects/container-bindings/<container-digest>` 记录绑定顺序；随后逐条核验成员：边界越界为 `boundary-out-of-range`，摘要不符为 `digest-mismatch`（冒称/顶替信号），切片不是受支持 ELF 为 `not-elf`/`digest-mismatch-not-elf`，全部一致才是 `verified`。`commit` 也可以在策略后附带一个或多个凭据路径，等价于先登记凭据再分析。

**地址归属。** 对查询字节 `L`（采样 PC 或返回地址的前一字节），容器内位置为 `p = mapping.offset + L - mapping.start`。解析器先取覆盖 `p` 的凭据边界，再对容器实际字节做 ELF 头扫描（`\x7fELF` 且能解析出可执行段），最后用成员自己的程序头把成员内文件偏移翻译成链接虚拟地址并查符号。工程师通过 `locate` 得到三档 `bucket`：

- `verified-member`：`p` 唯一落在字节可核验的成员范围内，并给出成员名、成员摘要、Build ID、符号与容器坐标。凭据与字节一致时 `code=member-verified`；凭据漏报但字节扫描证明存在时 `code=member-unreported-by-bytes` 并附 `member-boundary-unreported` 告警；凭据摘要/名称与字节冲突但字节身份唯一时仍按真实字节归因，`code=member-credential-conflict` 并附 `member-credential-digest-mismatch` 告警（包含冒称的名称、声称摘要与真实摘要）。
- `container-padding`：`p` 在装载窗口内、不在任何已核验成员范围中（成员间对齐填充、容器头尾、共享页内不属于成员的确切字节），`code=container-padding`。
- `undetermined`：证据不足以唯一认定，`code` 为 `member-range-overlap`（多个字节核验成员范围重叠）、`member-credential-invalid`（声明边界内不是 ELF）、`member-boundary-incomplete`（边界超出容器字节）、`container-position-out-of-range`、`container-unavailable` 或 `container-credential-unavailable`，并列出全部候选。

所有告警和候选都带 `locator`：映射 `id`、安装该映射的捕获序号 `installedAt`、容器摘要、窗口三元组和容器内位置，可直接回到原映射记录。同一映射页容纳一个成员尾部和另一个成员头部时，输出的 `page` 给出页区间与 `sharedWith` 成员列表；精确字节边界仍优先于页级粗粒度归属，只有边界证据本身冲突或缺损时才进入 `undetermined`。

**阶段结论的连续性。** 归因以“映射字节 → 成员摘要 → 成员链接地址 → 函数”为身份链；阶段内同名函数按成员摘要加符号起始地址区分，因此两个成员链接地址相同（如同为 `0x4010`）或导出同名函数时不会塌缩成一个桶。某个成员的凭据缺失、越界或被冒称只影响落在该范围的样本：能被自身字节和映射唯一证明的区间照常计入 `resolved` 并支持阶段判定，邻近成员的缺陷不会连坐；无法唯一归属的权重进入对应 `unresolvedLeaves` 原因，继续受策略的未归因比率约束。完整栈、丢失、策略与比较语义与单 ELF 完全一致。

**固定修订的跨试验室复核。** 每份案件结果除 `sources`（独立 ELF 的可用性钉）外，还包含 `containers` 钉：容器摘要、凭据摘要与凭据 ID、页大小、每个成员的边界/实际摘要/核验状态/架构/Build ID/符号数，以及字节扫描发现的未申报候选和全部发现。结果对象的规范字节哈希进入收据，收据链再由 `history` 校验。`replay` 用该修订的原始捕获、策略和这些钉重新解析，容器或凭据对象缺失、被改写、成员边界或字节变化都会以 `EVIDENCE_INTEGRITY` 失败。另一试验室拿到固定修订后可用 `check-container` 提交待核容器与凭据：只有与钉中的容器摘要、凭据和逐成员证据逐字段一致才返回 `ok`；结构相同、函数同名但字节不同的换件容器摘要不同，必然被拒。把换件另行 `register-container` 也不会影响原修订回放，因为身份完全由内容摘要隔离。传统单个 ELF 来件仍走 `register` + `mapping.image` 的原路径，现有测试与 `npm run acceptance` 保持可复查。

## 代码组织

`capture` 负责格式与映射时序，`images` 负责构建身份和 ELF 地址信息，`containers` 负责容器边界凭据、容器字节核验、成员扫描与三档范围认定，`resolve` 将真实地址映射成可检查的函数证据（`attribution` 聚合、`trace` 窗口、`locate` 单点查询），`review` 根据证据决定运行和版本对比状态，`vault` 保存原始输入、容器/凭据对象和可验证修订。 `tests` 分别检查各处业务决定，以及同一条记录在中断、补档和回放前后的观察差异；`tests/container.test.js` 覆盖同链接地址双成员、同页相邻、缺报、冒称、重叠歧义、修订钉与换件拒绝。
