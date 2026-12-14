# KDU 驱动适配层与驱动数据库 静态审查报告

| 项目 | 内容 |
|---|---|
| 仓库 / 分支 | XD-01/KDU @ master（本地快照 commit `8aac3bd`，工作区干净） |
| 审查范围 | `Source/Hamakaze/idrv/*`（68 个 provider 适配）、`Source/Hamakaze/kduprov.cpp`、`provdb.cpp`、`provlist.cpp`、`compress.cpp`、`Source/Tanikaze/*`、`Source/Utils/DBPACK`、`Source/Utils/PCOMP` |
| 方法 | 纯静态审阅 + 脚本化一致性核对（provider 表 ↔ `tanikaze.h` ↔ `data/kdu.db` 二进制目录 ↔ `consts.h`）+ 调用链交叉验证。**未在任何机器上执行、未修改任何代码** |
| 结论 | 未发现可在正常运行路径下**必然**触发的 P0；确认 P1 11 项、P2 16 项、P3 9 项。数据库目录结构本身完整自洽，问题集中在“能力声明与实际实现脱节”“跨页原语”“清理/留痕路径”三处 |

> 说明：本仓库的 `Source/Hamakaze/main.cpp` 是 HWID 驱动的精简变体（`HWIDLOAD_PROVIDER` / `HWIDLOAD_SC` / `HWIDLOAD_DB` 环境变量，默认 Intel NAL + shellcode V1），不是经典命令行版；报告中凡涉及“上层调用方”的判断均以本仓库代码为准。

---

## 1. 数据库与适配代码一致性核对（先给结论）

对 `data/kdu.db` 做了二进制目录解析，并与 `consts.h` / `tanikaze.h` / `kduplist.h` 三方比对，结果如下：

| 核对项 | 结果 |
|---|---|
| `kdu.db` 头（`RESOURCE_DB_HEADER`） | 魔数正确、`Version=1`、`EntryCount=75`、文件 2,072,534 字节 |
| 目录区 | 75 条 × 12 字节 = 900，数据区起点 912 = 12 + 75×12，无空洞 |
| 条目排序 / 唯一性 / 重叠 | 严格升序、ID 唯一、区间无重叠、无越界（最大 offset+size = 文件长度） |
| ID 覆盖 | 103–169（68 个驱动）+ 1000–1005（6 个数据资源）+ 2000/2001（2 个 victim 载荷），全部被 `tanikaze.h` 或 Hamakaze 引用 |
| `KDU_PROVIDER_*` 序号 | 0–67 连续，且 `gProvEntry[i].ProviderId == i` 全部成立（`kduplist.h` 数组下标 == DB 序号） |
| DB 条目数 vs 编译期 provider 数 | 68 == 68 |
| `MinNtBuild ≤ MaxNtBuild` | 全部成立 |
| 每个 provider 的 `ResourceId` 在 DB 中存在 | 全部命中 |

**即：数据库元数据与 `g_KDUProviders[]` 在“编号/资源/名称”层面是一致的**，没有错位、缺项或重复。真正的不一致发生在**语义层**（见 §3.2、§3.3）：DB 声明的能力标志与适配层实际提供的回调不匹配。

---

## 2. 缺陷清单（按严重度）

图例：**触发** = 复现所需条件；**影响面** 标注 provider 与 Windows 版本；优先级 P1 > P2 > P3。

### 2.1 P1（高：静默错数据、内核写错页、留痕/状态破坏）

| ID | 位置 | 摘要 |
|---|---|---|
| KDU-01 | [kduprov.cpp:1294](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L1294-L1298) | 打开设备失败时已加载的驱动不卸载 |
| KDU-02 | [kduprov.cpp:1340](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L1340-L1351) | `NO_UNLOAD_SUP` 路径跳过 Stop → 临时驱动文件与服务键永久残留 |
| KDU-03 | [winio.cpp:587](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winio.cpp#L587-L649)、[winring0.cpp:198](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winring0.cpp#L198-L230)、[lenovo.cpp:245](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lenovo.cpp#L245-L325) | 虚拟读写只翻译首页，跨页线性读写物理地址 → 读写错页 |
| KDU-04 | [lenovo.cpp:55](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lenovo.cpp#L55-L99) | PTE 读取返回值与非 Present 位未校验；4 级页表硬编码，LA57 系统翻译错误 |
| KDU-05 | [asrdrv.cpp:282](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/asrdrv.cpp#L282-L321) | 拷贝长度用页对齐值，越界写调用方缓冲区 |
| KDU-06 | [evga.cpp:97](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/evga.cpp#L97-L116) | 写请求固定 16 字节，实际按 8 字节粒度落盘 → 末尾 7 字节被清零 |
| KDU-07 | [echodrv.cpp:37](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/echodrv.cpp#L37-L67) | 忽略 `bSuccess`/`NumberOfBytesCopied`；全局客户端句柄不复位 |
| KDU-08 | [hilscher.cpp:46](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/hilscher.cpp#L46-L66) | `ReadFile/WriteFile` 短传输与 `SetFilePointer` 失败均视为成功 |
| KDU-09 | [lenovo.cpp:221](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lenovo.cpp#L221-L234) + [kduplist.h:917](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduplist.h#L917-L918) | 用恒 FALSE 的 stub 冒充物理读写能力，DB 又标 `PREFER_PHYSICAL` |
| KDU-10 | [dbk.cpp:534](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp#L534-L590)、[dbk.cpp:607](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp#L607-L651) | 映射/DSE 真实结果被丢弃，恒报失败 |
| KDU-11 | [kduprov.cpp:303](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L303-L309)、[kduprov.cpp:386](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L386-L444) | 把“第三方已加载”的同名驱动当成自己加载的，退出时卸载并删除其服务键 |

#### KDU-01 驱动加载成功、设备打开失败 → 驱动常驻且不留回收路径
- 位置：`KDUProviderCreate` 的失败分支。
- 触发：`StartVulnerableDriver` 成功（`NtLoadDriver` 返回成功、临时文件已写盘），随后 `KDUProvOpenVulnerableDriverAndRunCallbacks` 中 `NtCreateFile` 失败（SD 收紧、HVCI、驱动自身拒绝、设备名不符）。
- 代码只做了 `supHeapFree(DriverFileName)` / `supHeapFree(Context)`，**没有调用 `KDUProvStopVulnerableDriver`**。
- 影响：临时驱动文件留在 `%TEMP%`、`HKLM\System\CurrentControlSet\Services\<随机名>` 键留存，且易失驱动常驻内核（可被后续扫描发现）。所有 68 个 provider；Win7–11。
- 修复：失败分支统一走 `KDUProvStopVulnerableDriver(Context)`（幂等，内部先关句柄再卸载再删文件），再释放内存。

#### KDU-02 `NO_UNLOAD_SUP` provider 退出后残留两处痕迹
- 位置：`KDUProviderRelease` 中 `if (Context->Provider->LoadData->NoUnloadSupported)` 分支只打印提示。
- 触发：使用 `KDU_PROVIDER_DBUTIL23`(16) 或 `KDU_PROVIDER_SYSDRV3S`(24) 后正常退出。
- 影响：`%TEMP%\<随机>.tmp`（真实驱动 PE，可提取签名与哈希）+ 随机名 Services 键（`ImagePath` 指向该文件）永久残留；这两项正是取证最容易命中的 IOC。
- 修复：`NoUnloadSupported` 只应禁止 `NtUnloadDriver`，**不应**禁止删除服务键与安全擦除文件；建议拆成“卸载驱动”和“清理痕迹”两个动作。

#### KDU-03 跨页虚拟读写只翻译首页
- 位置：`WinIoReadWritePhysicalMemory`（[winio.cpp:587-649](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winio.cpp#L587-L649)）先 `TranslationRoutine(VirtualAddress)` 得到 `PhysicalAddress`，随后 `PhysicalAddress += offset` 按物理连续读 `NumberOfBytes`；`WRZeroRead/WriteKernelVirtualMemory`、`LddRead/WriteKernelVirtualMemory` 同构。
- 触发：目标虚拟区间跨越 4KB 边界（典型：`0x...FF8` 读 8 字节 PTE、`ci.dll` 页尾补丁、跨页 shellcode/映像写入）。
- 影响：第二页起的数据来自**物理相邻但与目标虚拟页无关**的页 —— 读取得到静默错误值（进而算出错误物理地址，二次写入即污染内核），写入则直接改坏无关内核页，可致 BSOD。
- 影响面（已逐一核实的三类实现）：WinIo 系列 12 个 —— `PATRIOT_MSIO64`、`GLCKIO2`、`ENEIO64`、`ENETECHIO64`、`PHYMEM64`、`ENETECHIO64B`、`ASUSIO2`、`ASUSIO3`、`INPOUTX64`、`MSI_WINIO`、`WINCOR`、`FLIR_PGRHOSTCTRL`；`WINRING0`(7)；`LENOVO_DD`(32)。Win7–11 全版本。其余 provider 的“V2P + 物理读写”组合未逐条验证，建议在通用层统一修复后一起回归。
- 修复：在通用层按页切分（`min(剩余, PAGE_SIZE - (VA & 0xFFF))` 逐页翻译），或统一改为“物理映射 + 页内偏移”原语，禁止跨页线性递推。**属于行为变更，需在 VM 快照内验证**。

#### KDU-04 LENOVO_DD 物理地址翻译缺少校验，且不支持 5 级页表
- 位置：`LddpVirtualToPhysical`；`LddReadVirtualAddressPrimitive` 返回值被丢弃，PTE 为 0 时回落 PDE，仍失败则继续用 0 值计算；`PageFrameNumber << 12` 前未检查 Present/Valid；地址构造使用 `supCreatePteHierarchy`（4 级掩码 `0x7FFFFFFFF8`）。
- 触发：目标地址 PTE 处于 transition/prototype（非 0 但 Present=0）；或运行在启用 LA57 的 Windows 11 机器上。
- 影响：得到 PFN=0（低 2MB 物理区）或错位 PFN 的“物理地址”，`LddControlDSE` / 映射会把它当真实地址写入 → 静默内核内存破坏或 BSOD；且失败被当作成功返回。仅 `KDU_PROVIDER_LENOVO_DD`(32)，Win10 RS4+ / Win11。
- 修复：校验 IOCTL 返回值、校验 PTE 有效位、参照 `pagewalk.cpp` 传入 `g_UseLA57` 处理 5 级页表；失败必须返回 FALSE 并置 LastError。

#### KDU-05 ASROCK RWE 物理读拷贝长度越界
- 位置：`RweReadPhysicalMemory`。
- 代码：`ULONG size = ALIGN_UP_BY(NumberOfBytes, PAGE_SIZE);` … `RtlCopyMemory(Buffer, RtlOffsetToPointer(data, PhysicalAddress - mapAddress), size);`
- 触发：任何 `NumberOfBytes < 4096` 或 `PhysicalAddress` 非页对齐的调用。
- 影响：向调用方缓冲区多写最多 4095 字节（若缓冲区在栈上即栈溢出），同时源端多读 4095 字节。当前仓库内可到达的调用点（`supEnumeratePhysicalMemory` 的页回调）都是页对齐整页，因此**目前未发现实际触发路径**；`tests/tests.cpp:232` 的 2 字节调用不在 `main()` 调用链上（`KDUTest()` 未接入）。
- 影响面：`KDU_PROVIDER_ASROCK2`(48)、`KDU_PROVIDER_ASROCK4`(50)，Win7–11。任何后续新增的“小尺寸物理读”（如 PTE 读取）都会立即踩中。
- 修复：拷贝长度改为 `NumberOfBytes`，映射长度改用 `supCalcPhysMapParams` 的 `offset + NumberOfBytes`。

#### KDU-06 EVGA 写原语粒度与请求长度不一致
- 位置：`EvgaWritePhysicalMemory` 循环内 `request.Value = BufferPtr[i]` 且恒传 `sizeof(request)`(16)。
- 触发：任意 `EvgaWritePhysicalMemory`（DSE 补丁 5 字节、映射 payload 数百字节）。
- 影响：驱动按 8 字节宽度落盘，逐字节循环虽能把目标区间写对，但**区间末尾之后的 7 个物理字节被清零**；若区间末尾贴页边界，则清零落到下一页 → 内核数据破坏。仅 `KDU_PROVIDER_EVGA`(44)，Win7–11。
- 修复：改为按 8 字节聚合（读-改-写）或按 `InputBufferLength` 精确传递宽度；写入前后做目标页读回校验。

#### KDU-07 ECHODRV 读写结果与句柄生命周期
- 位置：`EchoDrvReadWriteVirtualMemory` 直接 `return supCallDriver(...)`，`request.bSuccess` / `request.NumberOfBytesCopied` 未检查；`gEchoDrvClientHandle` 在 `EchoDrvUnregisterDriver` 关闭后未置 NULL，`EchoDrvOpenProcess` 也未检查 `procRequest.bSuccess`。
- 触发：驱动侧 `MmCopyVirtualMemory` 部分拷贝或失败但 IOCTL 返回 `STATUS_SUCCESS`；或注册后 unregister 再使用。
- 影响：短读时 `Buffer` 尾部保留调用方旧数据却被当内核字节使用（DSE 判断、PTE 解析都会算错）；句柄失效后每次 VM 访问都以无效 `ProcessHandle` 下发。仅 `KDU_PROVIDER_ECHODRV`(39)，Win7–11。
- 修复：校验 `bSuccess` 与 `NumberOfBytesCopied == NumberOfBytes`；关闭后 `gEchoDrvClientHandle = NULL`，使用前判空。

#### KDU-08 HILSCHER 短传输被当作成功
- 位置：`HilscherReadWritePhysicalMemoryPrimitive`；`bytesIO` 声明后从未参与判断，`SetFilePointer` 返回值也被忽略。
- 触发：驱动/设备返回短读短写；或 `SetFilePointer` 失败（仍在旧偏移继续读写）。
- 影响：物理读拿到的是 `Buffer` 中上一次的残留内容，`readBytes` 仍记为满额 → 上层（页表解析、DSE 校验）得到错误数据；写端则可能对错误物理位置执行写。仅 `KDU_PROVIDER_HILSCHER`(45)，Win7–11。
- 修复：校验 `bytesIO == NumberOfBytes` 与 `SetFilePointer != INVALID_SET_FILE_POINTER`。

#### KDU-09 LENOVO_DD 以 stub 冒充物理读写，导致映射路径必然失败且能力检查被绕过
- 位置：`kduplist.h:917-918` 把 `LddReadWritePhysicalMemoryStub`（恒 `SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE;`）同时注册为 `ReadPhysicalMemory` / `WritePhysicalMemory`；DB 条目 32 的 flags 为 `SIGNATURE_WHQL | PREFER_PHYSICAL | USE_SYMBOLS`。
- 触发：`-map` 类动作（`drvmap.cpp` 的 `KDUpMapDriverPhysicalTranslate`，因 `PREFER_PHYSICAL` 优先走物理路径）。
- 影响：`KDUProviderVerifyActionType` 的 `KDUpRwHandlersAreSet` 只判非空 → 检查通过；运行时每个物理读写都返回 FALSE → 映射失败但错误码是 `ERROR_CALL_NOT_IMPLEMENTED`，与“驱动不支持”难以区分。若走 `KDUControlDSE2` 的暴力枚举路径，则 `supEnumeratePhysicalMemory` 会遍历完整个物理内存后仍打印“DSE patch executed successfully”（虚假成功）。
- 修复：能力缺失应注册 NULL（让 `VerifyActionType` 走 VM 对或直接拒绝），或把 DB flags 改为 `PREFER_VIRTUAL`。

#### KDU-10 DBK 映射/DSE 结果被丢弃，恒返回失败
- 位置：`DbkMapDriver` 中 `BOOL bSuccess = FALSE;` 后调用 `DbkpMapAndExecuteCode(...)` 但**未把返回值赋给 `bSuccess`**，函数末尾 `return bSuccess;`；`DbkControlDSE` 同样 `BOOL bResult = FALSE;` 未接收结果。
- 触发：任何使用 `KDU_PROVIDER_DBK64`(21) 的映射或 DSE 修补。
- 影响：内核侧实际已成功，用户态却报告失败（`main.cpp` 据此返回 6），自动化流程会重复尝试/误判，且失败分支可能触发额外的卸载清理。Win7–11（DB 限制 Win10+）。
- 修复：`bSuccess = DbkpMapAndExecuteCode(...)` / `bResult = ...`；并补 `SetLastError` 语义。

#### KDU-11 退出时卸载“别人的”同名驱动
- 位置：`KDUProvIsAlreadyLoaded` 命中后直接返回成功，`Context->ServiceName` 保持空字符串；`KDUProviderRelease` 在 `StateLoaded` 时无条件 `KDUProvStopVulnerableDriver`，其内部在 `ServiceName` 为空时回退到 DB 的固定 `DriverName`，并 `fRemove=TRUE` 删除服务键树。
- 触发：目标机器上该脆弱驱动已被其它软件（反作弊、厂商工具、同名前作）安装并运行。
- 影响：KDU 退出时卸载并删除第三方服务注册（`HKLM\...\Services\<DriverName>`），破坏其它组件；若是安全软件的保护驱动，可能触发其自修复/告警。`NO_UNLOAD_SUP` 的 2 个 provider 例外。Win7–11。
- 修复：区分“本次加载”与“复用在位”，仅在 `Context->ServiceName` 非空（即本次真正创建了服务）时卸载；复用路径只关句柄。

### 2.2 P2（中：错误被掩盖、能力误报、可维护性缺陷、取证痕迹）

| ID | 位置 | 摘要与影响 |
|---|---|---|
| KDU-12 | [dbk.cpp:264](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp#L264-L274) 等 5 处 | `NTSTATUS ntStatus = supCallDriver(...)`，但 `supCallDriver` 返回 `BOOL`；失败值 0 满足 `NT_SUCCESS(0)`，**全部错误检查失效**。`DbkpFreeMemory`/`DbkpAllocateNonPagedMemory`/`DbkpExecuteCodeAtAddress` 在驱动拒绝时仍返回成功。provider 21 |
| KDU-13 | [kduprov.cpp:1098](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L1098-L1116) | 请求的 ProviderId 在外部 DB 中不存在时**静默替换为默认 provider 0**（Intel NAL）。对“只接受指定 provider”的场景会加载完全不同的驱动，且仅有一行提示。附带副作用：`prov->LoadData = provLoadData` 把 DB 条目指针写入全局 `g_KDUProviders[]`（包括被替换的下标 0），`KDUProviderUnloadDB()` 之后成为悬空指针。 |
| KDU-14 | [kduprov.cpp:609](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L576-L619) | DB 校验只查“版本相等 + 指针非空 + 条目数非 0”。缺：条目数 == `KDUProvGetCount()`、逐条 `ProviderId` 合法性/唯一性、`ResourceId != 0`、`DriverName/DeviceName` 非空、`MinNT ≤ MaxNT`。 |
| KDU-15 | [provdb.cpp:25](file:///workspace/KDU-c33510d1/Source/Hamakaze/provdb.cpp#L25-L33) | 内置 DB 是 `{{}}`（全 0）但 `NumberOfEntries = 1`，通过 KDU-14 的校验并打印“Database DBEMB version is OK”，随后以 `ResourceId=0` 走完全部失败路径。而 `Hamakaze/resource.rc` 根本不含驱动资源 → **内置模式永远不可用**，却伪装成可用。 |
| KDU-16 | [compress.cpp:33](file:///workspace/KDU-c33510d1/Source/Hamakaze/compress.cpp#L33-L78) | `KDULookupResourceFromDatabase` 不校验 `Header->Version`、不校验 `EntryCount` 上限、不校验 `Offset+Size` 是否落在资源数据内 → 被截断/篡改的 `dw.bin` 会触发越界读。 |
| KDU-17 | [kduprov.cpp:647](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L647-L671) | `HWIDLOAD_DB` 指定的任意 DLL 会被直接解析：无签名/哈希校验，且条目里存的是**进程内绝对指针**（`Entries`、`DriverName`），等价于“把任意文件当指针表反序列化”。加载时用 `DONT_RESOLVE_DLL_REFERENCES` 只能防代码执行，防不住任意读/借 KDU 之手把攻击者提供的驱动映像加载进内核。 |
| KDU-18 | [sup.cpp:674](file:///workspace/KDU-c33510d1/Source/Hamakaze/sup.cpp#L674-L698) | `supVerifyMappedImageMatchesChecksum` 对非 PE 载荷退化为“`FileLength == FileLength`”恒真 → `IDR_DATA_*`（`.cat`/`.inf`/`.sig`/附属 exe 的提取见 `suExtractFileToTemp`）**完全没有完整性校验**，损坏会被静默接受。 |
| KDU-19 | [PCOMP.cpp:35](file:///workspace/KDU-c33510d1/Source/Utils/PCOMP/PCOMP.cpp#L35) / [consts.h](file:///workspace/KDU-c33510d1/Source/Shared/consts.h) | 压缩密钥三处独立定义：`PROVIDER_RES_KEY`（运行期异或）、PCOMP 默认 `PROVIDER_RES_KEY_DEFAULT ' uwu'`、命令行参数。用错密钥的工具链产物能被打包进 DB 且**无人校验**，运行期表现为 `ApplyDeltaB` 失败 → provider “莫名不可用”。DBPACK 也不验证每个 `.bin` 是否可解密/是 PE。 |
| KDU-20 | [tanikaze.h](file:///workspace/KDU-c33510d1/Source/Tanikaze/tanikaze.h) 条目 25/39/40/41/43 | `PostOpenDriver = NULL` 但 flags 未置 `NO_FORCED_SD`（GMER/KPH/PROCEXP/DBK/KOBJEXP/KREGEXP/NEACSAFE64 等同类 provider 都置了）。元数据声称“会收紧设备 SD / 收窄句柄权限”，实际不会 → 设备对象 ACL 保持驱动默认（多为 Everyone/Administrators 全权限）。 |
| KDU-21 | [asrdrv.cpp:178](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/asrdrv.cpp#L178-L217) | `AsrCallDriver` 从不 `supHeapFree(pvEncryptedCommand)`（`AsrEncryptDriverRequest` 内 `supHeapAlloc`）→ 每次物理读写泄漏一次加密缓冲；页表遍历量级下可达 MB 级。providers 28/48/49/50/51 |
| KDU-22 | [winio.cpp:876](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winio.cpp#L876-L944) | `WinIoRegisterDriver` 每次只覆盖部分全局量：`g_PhysAddress64bit`、`g_SpecifyOffset`、`g_pvAESKey` **从不清零**。同进程内换 provider（或 `HWIDLOAD_PROVIDER` 重入）会沿用上一个 provider 的映射语义 → 读写落在错误物理地址。 |
| KDU-23 | [tpw.cpp:94](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/tpw.cpp#L94-L155) / [nvidia.cpp:86](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/nvidia.cpp#L86-L109) / [dell.cpp:224](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dell.cpp#L224-L275) | 短传输不校验：`tpw` 丢弃 `ioStatus.Information` 且每轮先清零缓冲（驱动不回填时把 0 当真实字节）；`nvidia` 只用 NTSTATUS 判定；`dell` 分配 `+13` 字节却按 `NumberOfBytes` 拷贝、不校验 Information。providers 55/56/40/33 |
| KDU-24 | [zodiacon.cpp:527](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/zodiacon.cpp#L527-L600) / [dbk.cpp:206](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp#L206-L232) | 自定义 `StartVulnerableDriver` 复制了加载逻辑但不生成随机服务名（用 DB 固定 `DriverName`），与统一路径的“随机名 + 安全擦除”策略不一致 → KOBJEXP/KREGEXP/DBK 三个 provider 的痕迹更明显，且删除逻辑各自实现（`DeleteFile` vs `supSecurelyDeleteFile`）。 |
| KDU-25 | [README.md:147](file:///workspace/KDU-c33510d1/README.md#L147) | 文档要求“`kdu.exe` 与 `drv64.dll` 同目录”，代码实际加载 `dw.bin`（`DRV64DLL`），且没有回退尝试 `drv64.dll`。按文档部署 → DB 加载失败 → 落到 KDU-15 的死分支。 |
| KDU-26 | [netEase.cpp:255](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/netease.cpp#L255-L263) | `BYTE packetBuffer[16]` 只填 13 字节就整块加密下发（写侧 21/32），未初始化栈字节被送进内核过滤器：既泄露栈内容，也可能被驱动校验拒绝。provider 54 |
| KDU-27 | [Tanicaze.vcxproj](file:///workspace/KDU-c33510d1/Source/Tanikaze/Tanikaze.vcxproj) / [dbmanifest.txt](file:///workspace/KDU-c33510d1/Source/Utils/DBPACK/dbmanifest.txt) | `data\kdu.db` 以 `<None>` 形式挂在工程里，**没有任何构建步骤调用 DBPACK**；DB 与 `drv/*.bin`、`dbmanifest.txt` 可能长期漂移，且 manifest 手写的 ID 不与 `consts.h` 交叉校验（写错 ID 不会报错，只会让某个 provider 加载错误驱动）。 |

### 2.3 P3（低：诊断误导、死代码、格式隐患）

| ID | 位置 | 摘要 |
|---|---|---|
| KDU-28 | [rtcore.cpp:90](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/rtcore.cpp#L90) | `RTCoreReadMsr` 用 `request.ValueLow & 0xfffff000ul` 合成 64 位值，把 MSR 低 12 位强制清零（疑似从 CR3/页表基址代码复制而来）。当前无调用者，属潜伏缺陷。provider 1 |
| KDU-29 | 多处（[lha.cpp:65](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lha.cpp#L65-L104)、[gmer.cpp:85](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/gmer.cpp#L85-L127)、[winring0.cpp:73](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winring0.cpp#L73-L107)、[intel.cpp:336](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/intel.cpp#L336-L359)） | `dwError = ERROR_SUCCESS` 初始化后，分配/映射失败分支不赋值 → 返回 FALSE 且 `SetLastError(ERROR_SUCCESS)`，上层打印“成功”的错误码；`intel.cpp` 内层 `if` 缺 `else` 导致 `MmMapIoSpace` 失败被吞。 |
| KDU-30 | [hp.h:76](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/hp.h#L76-L88)、[ipcdec.h:32](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/ipcdec.h#L32-L48) | `#pragma pack(1)` 的描述与“PHYSICAL_ADDRESS 8 字节对齐”的常规驱动结构冲突：HP 写请求 `SourceBuffer` 落在 +12（自然对齐应为 +16），IPC 请求 `PhysicalAddress` 落在 +12（自然对齐 +16）。若内核侧未同样 `pack(1)`，则读到的物理地址/指针错位（IPC 一旦成立即为 P1）。**需实机/反汇编确认**，见 §6。 |
| KDU-31 | [dbk.cpp:620](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp#L620-L631) | `RtlCopyMemory(shellBuffer, BaseShellDSEFix, shellSize)` 在 `if (shellSize > SHELLCODE_SMALL)` 检查**之前**执行，`shellBuffer` 仅 0x200；当前 stub 很小未触发，stub 变大即栈溢出。 |
| KDU-32 | [tests.cpp:232](file:///workspace/KDU-c33510d1/Source/Hamakaze/tests/tests.cpp#L232) | `KDUTest()` 未接入 `main()`（死代码），且内部无条件调用 `ReadKernelVM`/小尺寸 `ReadPhysicalMemory` —— 一旦接入，对 `ReadKernelVM == NULL` 的 18 个物理型 provider 会直接空指针调用。 |
| KDU-33 | [tanikaze.h](file:///workspace/KDU-c33510d1/Source/Tanikaze/tanikaze.h) | DB 无逐条哈希/签名，完整性% 依赖“PE 校验和”（对非 PE 载荷失效，见 KDU-18）与整包 DLL 签名；`RESOURCE_DB_VERSION` 也没有运行期校验。 |
| KDU-34 | [DBPACK.cpp:312](file:///workspace/KDU-c33510d1/Source/Utils/DBPACK/DBPACK.cpp#L312) | 重复 ID 的报错走 `OutputDebugStringA`（Release 下终端无输出），只返回 1；对 `ID="file"` 之外的行（拼写错误、注释）静默忽略。 |
| KDU-35 | [export.def](file:///workspace/KDU-c33510d1/Source/Tanikaze/export.def) | 数据符号导出未加 `DATA` 修饰（`EXPORTS gProvTable`），依赖 `GetProcAddress` 的实现细节；`gProvEntry` 未导出，外部无法核对条目。 |
| KDU-36 | [kduprov.cpp:1256](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduprov.cpp#L1256-L1258) | `supBuildRandomTempFile` 在 `GetTempPath` 失败时静默产出空名，随后写文件失败，错误码指向 `ERROR_PATH_NOT_FOUND`，与真实原因（Temp 不可写）不符。 |

---

## 3. 能力声明 ↔ 实现 的系统性偏差

### 3.1 机器核对结果（68 条逐一比对 flags / 回调）

- `PREFER_PHYSICAL` / `PHYSICAL_BRUTE_FORCE` → 必须 `(ReadPhysical & WritePhysical)` 或 `(ReadKernelVM & WriteKernelVM)`：**全部满足，但 KDU-09 属于“用 stub 满足”**。
- `ROOT_FROM_LOWSTUB` → `VirtualToPhysical != NULL`：全部满足。
- `OPENPROCESS_SUPPORTED` ↔ `OpenProcess != NULL`：5 个 provider（PROCEXP/ZEMANA/BINALYZE_IREC/RAZER/ECHODRV）双向一致。
- `USE_SUPERFETCH` → `ValidatePrerequisites = KDUValidatePrerequisitesForSuperfetch`：全部一致（TPUP/TOSHIBA/LENOVOMSRIO/AMD_AFF/MATROX/LECO/IPCDEC/KONTRON/WINHDD/TELEDYNE）。
- `MapDriver` 缺失的只有 IREC(41)/RAZER(43)，其 `SupportedShellFlags = NONE` 且仅提供 OpenProcess —— **语义自洽**，但 `KDUProviderVerifyActionType(ActionTypeMapDriver)` 没有针对“provider 不支持映射”的显式前置拒绝，只能等到 `Callbacks.MapDriver` 为空时才失败，错误信息不指向“该 provider 只支持进程操作”。

### 3.2 需要修的语义偏差

1. **KDU-09**：LENOVO_DD 物理能力 = stub + `PREFER_PHYSICAL` → 映射必失败。
2. **KDU-20**：5 个 provider `PostOpenDriver = NULL` 但缺 `NO_FORCED_SD`。
3. **KDU-15**：内置空 DB 通过校验。
4. `KDU_PROVIDER_KEXPLORE`(36) 复用 `KObExp*` 函数与 `IOCTL_KOBEXP_*`（0x901/0x902），而 DB 把它描述为独立驱动/独立设备（`db/KExplore.bin`）。若 KExplore 驱动的 dispatch 与 KObjExp 不同，则该 provider 永远拿不到数据。**未见代码内证据说明二者同源，列为待实机确认项（§6）**。

### 3.3 已确认无问题的部分（避免重复排查）

- `atszio` / `directio64` / `marvinhw` / `phymem`(RTKIO) / `alcpu` / `amd`(PdFw/Aff) / `matrox` / `leco` / `rzpnk` / `tpup`：IOCTL 常量、结构尺寸、`CTL_CODE` 位域重算均正确，映射/解除映射成对，缓冲区按 `supCalcPhysMapParams` 处理页内偏移。
- `kph` / `procexp`：全局 section 句柄由 Register 建立、Unregister 关闭并置 NULL，无未初始化使用路径。
- `zemana`：`ZmShellStager`/`ZmShellDSEFix` 的补丁偏移与 `shellmasm.asm` 逐条指令对应；stager 缓冲区 `4096-16+4` 与 `StagerShellSize <= 2048` 检查自洽。
- 12 个 WinIo 系 provider 全部挂了 `WinIoRegisterDriver`（不存在“IOCTL 全局量未初始化”的入口）；`WinRing0`(7) 等使用固定 IOCTL 的适配层不需要注册回调，`RegisterDriver = NULL` 属正常设计。

---

## 4. 资源格式与校验链路

实际链路（本仓库）：

```
drv/*.bin  --PCOMP(密钥 XOR + msdelta 压缩)-->  .bin
           --DBPACK(排序 + 12B 目录 + 拼接)-->  data/kdu.db
           --Tanikaze/resource.rc (IDR_KDUDB = 7000, RCDATA)--> drv64.dll
           --发布时改名-->  dw.bin  --LoadLibraryEx(DONT_RESOLVE)--> kdu.exe
           --KDULookupResourceFromDatabase(二分)--> 条目
           --KDUDecompressResource(异或 → ApplyDeltaB → PE 校验和)--> 驱动映像
           --supWriteBufferToFile(%TEMP%\<随机>.tmp)--> NtLoadDriver
```

逐段评估：

| 环节 | 状态 | 问题 |
|---|---|---|
| 目录格式 | 正常 | 头/目录/数据区自洽，升序、唯一、无重叠（见 §1） |
| 目录健壮性 | 不足 | 无 `Version` 校验、无 `EntryCount` 上限、无 `Offset+Size` 边界检查（KDU-16）；依赖“条目升序”但运行期不验证，手工改库会静默查不到 |
| 单条完整性 | 弱 | 仅靠 PE 校验和；非 PE 载荷恒真（KDU-18）；无逐条哈希（KDU-33） |
| 密钥一致性 | 脆弱 | 三处独立定义，无构建期校验（KDU-19） |
| 构建可复现性 | 无 | `kdu.db` 是手工产物，工程无 DBPACK 步骤，manifest 与 `consts.h` 无交叉校验（KDU-27） |
| 运行期信任边界 | 过宽 | `HWIDLOAD_DB` 任意 DLL → 指针表反序列化（KDU-17） |
| 痕迹清理 | 部分 | 正常路径会 `supSecurelyDeleteFile` 删 `dw.bin` 与临时驱动；但 KDU-01/KDU-02 两条路径不清理 |

结论：**“资源格式正确、链路可用”，但“校验链只覆盖了一半”**——目录层面没有边界防御，条目层面非 PE 载荷无校验，构建层面无一致性门禁。

---

## 5. 扩展接口与可维护性评估

新增/更新一个 provider 目前需要同步修改 **6 处**，其中 3 处是“位置敏感”的隐式契约：

| # | 位置 | 是否强制 | 风险点 |
|---|---|---|---|
| 1 | `consts.h`：`IDR_*`、`KDU_PROVIDER_*` | 是 | 序号必须连续且与数组下标一致 |
| 2 | `idrv/<name>.cpp/.h` | 是 | 无接口约束检查（例如 `provReadKernelVirtualMemory` 与 `provVirtualToPhysical` 的语义约定只写在注释里） |
| 3 | `kduplist.h`：**按下标插入** | 是 | 中间插入会平移后续所有 provider 的编号；无 `static_assert` 保护 |
| 4 | `tanikaze.h`：**按相同下标插入** | 是 | 与 3 的对应关系仅靠人工保证；序号写错不会报错，只会让 A 的能力配上 B 的资源 |
| 5 | `DBPACK/dbmanifest.txt` + `drv/<name>.bin` + 运行 PCOMP | 是 | ID 手写，无与 `consts.h` 的交叉校验；密钥靠记忆 |
| 6 | 重新生成 `data/kdu.db` | 是 | 无构建步骤，易与源码脱节 |

结构性问题：

1. **`ProviderId` 既是“编号”又是“数组下标”**。`KDUProviderCreate` 直接用 `g_KDUProviders[providerId]`，而 `providerId` 来自 DB 条目，二者之间没有任何断言。若 DB 与二进制版本漂移（例如只替换了 `dw.bin` 但 `KDU_VERSION_BUILD` 未变），就会把 A 的回调配给 B 的驱动 —— 这是最危险的一类错配，且无运行期检测。
2. **能力声明分散**：`KDUPROV_FLAGS_*`（DB）+ 回调是否为空（代码）+ `SupportedShellFlags`（DB）三处共同决定“能不能做某事”，但校验只在 `KDUProviderVerifyActionType` 里做了一次宽松检查，`PreferPhysical`、`NoForcedSD` 与回调的一致性无人校验（KDU-09/KDU-20 就是漏网的实例）。
3. **加载/卸载逻辑被复制**：`KDUProvLoadVulnerableDriver` 是统一实现（随机服务名、失败回退原名、安全删除），但 `ZdcStartVulnerableDriver`、`DbkStartVulnerableDriver`、`DbUtil*`、`NetEase*` 各自又写了一套（KDU-24），导致“隐蔽性”策略在不同 provider 上不一致。
4. **无自检入口**：没有“列出 DB 中所有条目并与编译期表逐一比对”的调试命令，问题只能等到运行期暴露。

### 建议的扩展接口改造（不改行为、可分阶段）

- **A. 编译期断言**（零风险，先做）
  `static_assert(RTL_NUMBER_OF(g_KDUProviders) == KDU_PROVIDER_MAX, ...)`；在 `KDU_PROVIDER` 结构体内增加 `ULONG ProviderId;` 字段并逐条填写，加载时校验 `g_KDUProviders[i].ProviderId == i`。
- **B. 运行期 DB 校验加强**（KDU-14）
  `NumberOfEntries == KDUProvGetCount()`；逐条校验 `ProviderId ∈ [0,count)` 且唯一、`ResourceId != 0`、`DriverName/DeviceName` 非空、`MinNT ≤ MaxNT`、`SupportedShellFlags != 0`；任一条不满足即整体拒绝，并打印条目号。
- **C. 统一 load 路径**（KDU-24）
  抽出 `KDUProvLoadVulnerableDriverEx(Context, lpServiceName /*NULL=随机*/)`，让自定义 Start 只负责“准备文件/安装包”，命名与清理全部复用统一实现。
- **D. DB schema v2**（中长期，最值得做）
  把 `KDU_DB_ENTRY` 里的指针改为“偏移 + 长度”、字符串改为偏移，并在头里加 `Crc32`。这样 `kdu.db` 可以脱离 DLL 存在（一个资源文件即可），彻底消除“指针表反序列化”和“编译器布局耦合”（KDU-17/KDU-33），也让新增 provider 只需改数据文件。
- **E. 生成式 manifest**
  由 `consts.h` 生成 `dbmanifest.txt`（或让 DBPACK 直接 `#include "../Shared/consts.h"` 校验 ID 存在且未重复使用），把第 5 步的人工错误变成构建错误；在 CI 里加一步“解析 `kdu.db` 并与 `consts.h` 比对”的离线检查（本轮用的脚本可直接改造）。

---

## 6. 需实机/反汇编确认的项（本轮未下结论）

以下三项静态无法判定，建议在**可快照**的 VM 中验证，验证前不要改动：

1. `ipcdec.h` 的 `pack(1)` 请求结构（`PhysicalAddress` 位于 +12）是否与内核驱动一致。若驱动按自然对齐解析，则物理地址高 32 位错位 → 直接读写错误物理页（升级为 P1）。
2. `hp.h` 的 `HPWKS_WRITE_INPUT` 同上（`SourceBuffer` 位于 +12 vs +16）。
3. `KEXPLORE`(36) 复用 `KObExp*` IOCTL（0x901/0x902）是否被 KExplore 驱动接受；以及 `evga`/`tpw` 驱动的写入宽度是否真按 `InputBufferLength-8` 推断（决定 KDU-06 的触发面）。

---

## 7. 建议的修复顺序（方案，不含代码改动）

| 阶段 | 内容 | 风险 | 验证 |
|---|---|---|---|
| 第 1 批（不改行为） | KDU-01、KDU-02、KDU-10、KDU-12、KDU-21、KDU-22、KDU-27、KDU-29 | 低（仅补清理与错误传播） | 单机 + VM 冒烟即可 |
| 第 2 批（校验加固） | KDU-14、KDU-15、KDU-16、KDU-18、KDU-19、KDU-33、KDU-35 | 低（拒绝非法 DB，合法库不受影响） | 用篡改过的 `dw.bin`/`kdu.db` 做负向用例 |
| 第 3 批（原语正确性） | KDU-03、KDU-04、KDU-05、KDU-06、KDU-07、KDU-08、KDU-09、KDU-13、KDU-23 | 中（改变读写粒度/失败语义） | **必须** VM 快照、逐 provider 跑页边界用例（4KB-8 / 4KB+8 偏移） |
| 第 4 批（结构改造） | KDU-11、KDU-17、KDU-24、KDU-20、DB schema v2 + 生成式 manifest | 中高 | 全 provider 回归 + 留痕检查（`%TEMP%`、Services 键、驱动加载记录） |

---

## 8. 已排除的疑似问题（避免重复排查）

- `KDUProviderPostOpen` 中 `supHeapFree(defaultAcl)` 与 `supHeapFree(driverSD)` **不是** 双重释放：`supCreateSystemAdminAccessSD` 返回的 SD 与 ACL 是两块独立分配（`sup.cpp:1691` 起）。
- `supLoadDriverEx` 的 `&szBuffer[keyOffset]` 相对键路径计算正确（`NT_REG_PREP` 含结尾 NUL，偏移 18 恰好跳过 `\Registry\Machine`）。
- `asrdrv` 的 `ASRDRV_REQUEST`（46 字节，pack(1)）与 `encKey[32]` 的 `RtlCopyMemory(&encKey[13], Key, 16)` 未越界。
- 全部 68 条 DB 条目的 `ProviderId`/`ResourceId`/名称三方一致；`kdu.db` 无重复、无缺失、无越界（详见 §1）。
- `MapMemRegisterDriver` 对 TELEDYNE/KONTRON 等 `SourceBaseMapMem` 但使用自有 IOCTL 的 provider 不构成污染（这些 provider 不注册该回调或注册后不使用）。

---

## 9. 附录：本轮修复对照（已落地）

> 以下改动只涉及 `idrv`、`Tanikaze`、`compress.cpp`、`provdb.cpp`、`Utils`。`kduprov.cpp` / `victim.cpp` 按约定未改动，相关缺口见 §9.2。
> 注意：`tanikaze.h` 的元数据改动需重新编译 `drv64.dll`（发布名 `dw.bin`）才会在运行期生效。

### 9.1 已修改文件与问题映射

| 问题 | 文件 | 改动 |
|---|---|---|
| KDU-03 | [winio.cpp:580](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winio.cpp#L580-L660) | 新增 `WinIoReadWriteKernelVirtualMemory`，按 4KB 页逐页翻译；读写入口改为薄封装 |
| KDU-03 | [winring0.cpp:193](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winring0.cpp#L193-L285) | 同上，`WRZeroReadWriteKernelVirtualMemory` |
| KDU-03 / KDU-04 | [lenovo.cpp:262](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lenovo.cpp#L262-L356) | 读写循环在页边界重新翻译；V2P 校验 IOCTL 返回值与 PTE/PDE 有效位，2MB 页要求 `LargePage` |
| KDU-04 | [lenovo.cpp:66](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lenovo.cpp#L66-L74) | 5 级页表（LA57）时返回 `ERROR_NOT_SUPPORTED`，不再产出错误物理地址（待 VM 验证后可改为 5 级掩码实现） |
| KDU-09 | [kduplist.h:916](file:///workspace/KDU-c33510d1/Source/Hamakaze/kduplist.h#L916-L918)、[tanikaze.h](file:///workspace/KDU-c33510d1/Source/Tanikaze/tanikaze.h) | 移除 stub 注册（改 NULL），`LENOVO_DD` flags 改为 `PREFER_VIRTUAL`；删除 `LddReadWritePhysicalMemoryStub` 实现与声明 |
| KDU-20 | [tanikaze.h](file:///workspace/KDU-c33510d1/Source/Tanikaze/tanikaze.h) | ZEMANA(25)、ECHODRV(39)、NVOCLOCK(40)、IREC(41)、RAZER(43) 补 `NO_FORCED_SD` |
| KDU-15 | [provdb.cpp:25](file:///workspace/KDU-c33510d1/Source/Hamakaze/provdb.cpp#L25-L45) | 内置表 `NumberOfEntries` 置 0，使空表被 `KDUProviderValidateDb` 拒绝而不是当作 1 条全零条目 |
| KDU-16 | [compress.cpp:33](file:///workspace/KDU-c33510d1/Source/Hamakaze/compress.cpp#L33-L129) | `KDULookupResourceFromDatabase` 增加 `DatabaseSize` 参数，校验签名/版本/条目数上限/ID 严格升序/每条 `Offset+Size` 边界；调用点传入实际资源长度 |
| KDU-05 | [asrdrv.cpp:288](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/asrdrv.cpp#L288-L337) | 映射长度改为 `offset + NumberOfBytes` 并按 `NumberOfBytes` 拷贝，移除页对齐越界拷贝 |
| KDU-06 | [evga.cpp:89](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/evga.cpp#L89-L145) | 单字节写改为 8 字节对齐读-改-写，避免末尾 7 字节被清零 |
| KDU-07 | [echodrv.cpp:37](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/echodrv.cpp#L37-L95) | 校验 `bSuccess`/`NumberOfBytesCopied`；客户端句柄判空、关闭后置 NULL；`OpenProcess` 失败不返回 PID 伪装句柄 |
| KDU-08 | [hilscher.cpp:31](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/hilscher.cpp#L31-L90) | 校验 `SetFilePointer` 与 `bytesIO == NumberOfBytes`；请求结构清零 |
| KDU-10 / KDU-12 / KDU-31 | [dbk.cpp](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/dbk.cpp) | `bSuccess`/`bResult` 正确接收返回值；5 处 `supCallDriver` 改用 BOOL；shellcode 尺寸检查移到拷贝之前 |
| KDU-21 | [asrdrv.cpp:213](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/asrdrv.cpp#L213-L222) | `AsrCallDriver` 释放加密请求缓冲 |
| KDU-22 | [winio.cpp:903](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winio.cpp#L903-L922) | `WinIoRegisterDriver` 入口整体复位 IOCTL/映射例程/64 位地址/offset/AES key |
| KDU-23 | [tpw.cpp:94](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/tpw.cpp#L94-L160) | 读路径校验 `ioStatus.Information`（仅当驱动上报非零时判定短读） |
| KDU-26 | [netease.cpp:255](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/netease.cpp#L255-L300) | 读/写请求缓冲先清零，不再把栈残留发给驱动 |
| KDU-28 | [rtcore.cpp:90](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/rtcore.cpp#L90) | 去掉 MSR 低 12 位掩码 |
| KDU-29 | [intel.cpp:336](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/intel.cpp#L336-L354)、[lha.cpp:65](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/lha.cpp#L65-L110)、[gmer.cpp:85](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/gmer.cpp#L85-L130)、[winring0.cpp:102](file:///workspace/KDU-c33510d1/Source/Hamakaze/idrv/winring0.cpp#L102-L108) | 分配/映射失败时设置真实错误码，不再返回 `ERROR_SUCCESS` |
| KDU-19 | [PCOMP.cpp:35](file:///workspace/KDU-c33510d1/Source/Utils/PCOMP/PCOMP.cpp#L35-L42) | 默认压缩密钥改为引用 `consts.h` 的 `PROVIDER_RES_KEY` |
| KDU-34 | [DBPACK.cpp:311](file:///workspace/KDU-c33510d1/Source/Utils/DBPACK/DBPACK.cpp#L311-L315) | 重复 ID 从 `OutputDebugStringA` 改为 `printf_s`，Release 下可见 |

### 9.2 交给客户端侧（`kduprov.cpp` / `victim.cpp` 等用户态加载路径）

| 问题 | 位置 | 需要做的事 |
|---|---|---|
| KDU-01 | `kduprov.cpp:1294` | 设备打开失败分支调用 `KDUProvStopVulnerableDriver`，避免驱动常驻 + 临时文件/服务键残留 |
| KDU-02 | `kduprov.cpp:1340` | 把“卸载驱动”与“清理痕迹（服务键 + 安全擦除文件）”拆开，`NO_UNLOAD_SUP` 仍执行后者 |
| KDU-11 | `kduprov.cpp:303`、`386` | 仅在 `Context->ServiceName` 非空（本次真正创建服务）时卸载；复用第三方已加载驱动时只关句柄 |
| KDU-13 | `kduprov.cpp:1098` | DB 无此 ProviderId 时返回 NULL 而不是静默替换为 0；`KDUProviderUnloadDB` 时清空 `g_KDUProviders[].LoadData`（当前为悬空指针） |
| KDU-14 | `kduprov.cpp:576` | `KDUProviderValidateDb` 增加：条目数 == `KDUProvGetCount()`、逐条 `ProviderId` 合法且唯一、`ResourceId != 0`、`DriverName/DeviceName` 非空、`MinNT <= MaxNT` |
| KDU-17 | `kduprov.cpp:647` | `HWIDLOAD_DB` 路径增加签名/哈希或目录约束校验（当前可解析任意 DLL 的指针表） |
| KDU-36 | `kduprov.cpp:1256` | 检查 `supBuildRandomTempFile` 返回值，失败时给出明确错误 |

### 9.3 本轮明确未改（需实机/反汇编确认或属结构性改造）

- KDU-18：非 PE 载荷的校验和判断恒真。直接改会使 `IDR_DATA_*`（`.cat`/`.inf`）提取失败，需先确定这些资源是否应纳入校验。
- KDU-23（nvidia/dell 部分）：需要先确认驱动是否回填 `Information`，否则严格校验可能使原本可用的 provider 失败。
- KDU-24：`Zdc/Dbk/DbUtil/NetEase` 各自实现的加载路径合并为统一入口，牵涉卸载与留痕语义，建议在 VM 快照内单独做。
- KDU-27：`kdu.db` 生成步骤纳入构建（并让 manifest 与 `consts.h` 交叉校验）。
- KDU-30：`hp.h` / `ipcdec.h` 的 `pack(1)` 结构需用驱动反汇编确认。
- KDU-33 / KDU-35：DB schema v2（偏移 + 哈希）与 `export.def` 的 `DATA` 修饰。

---

*§1–§8 为静态审查结论；§9 为按本报告落地的修复对照，修复后仓库仅改动上列文件。*
