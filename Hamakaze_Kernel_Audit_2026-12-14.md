# Hamakaze 内核侧全量审查报告

- 仓库：XD-01/KDU（master）
- 范围：`Source/Hamakaze` 内核侧 —— 驱动映射（drvmap / shellcode / pagewalk / sup 中的页表与物理内存助手）、DSE（dsefix / shellmasm）、EPROCESS 与句柄表对象操作（ps）、驱动加载/卸载链路（kduprov / victim / sup）
- 方式：只读代码审查（未运行、未改代码）。凡涉及内核行为的结论均标注“需 VM 快照验证”。
- 日期：2026-12-14

## 0. 先决事实（影响优先级判断）

1. **当前构建的可达路径只有一个**：`main()` → `HwlMapDriver()` → `KDUProviderCreate(ActionTypeMapDriver)` → `KDUMapDriver`。命令行分发器已不存在（`Source/Hamakaze/main.cpp:485` 是唯一入口，无 `wmain`/CLI 分派）。
2. 因此 **DSE（`KDUControlDSE*`）、EPROCESS/PPL/句柄表（`ps.cpp`）、`KDUDumpProcessMemory`、`provlist` 等均已编译进二进制但不可达**。这些缺陷属于“休眠缺陷”：一旦恢复 CLI 或复用这些函数，风险立即生效。
3. 映射链路的输入（驱动镜像）来自 stdin，完全由调用者控制；shellcode 侧的解析对象则是 **内核中一段可被任意管理员进程改写的命名共享节**。两者都不能视为可信输入。
4. `README.md` 明确声明不清理 `MmUnloadedDrivers` / `PiDDBCacheTable`（PatchGuard 与稳定性原因）。本报告遵守该约束，不把“清理内核卸载记录”列为修复项，只给出不触碰 PatchGuard 的加固路径。
5. 未做运行时验证。标注 `[需VM]` 的条目必须先在可快照的 Win10/Win11 虚拟机中复现确认，再决定修复方式。

## 1. 严重度定义

| 级别 | 定义 | 处理要求 |
|---|---|---|
| P0 | 可直接造成内核内存破坏/蓝屏/死循环；触发条件在现实使用中可达（畸形输入、调试构建、特定 DB 配置） | 合入任何其他改动前修复 |
| P1 | 高概率不稳定、破坏宿主既有配置，或构成决定性取证痕迹（一条即可定性） | 本迭代修复 |
| P2 | 条件性不稳定/兼容性问题；可被关联分析利用的痕迹；明显的健壮性缺口 | 排期修复 |
| P3 | 代码卫生、诊断性、边角问题、跨模块一致性问题 | 随手修/记录 |

## 2. 缺陷总表

| ID | 级别 | 位置 | 摘要 |
|---|---|---|---|
| P0-1 | P0 | `shellcode.cpp` ScDispatchRoutineV1/V2/V3、ScLoaderRoutineV1 | 内核 shellcode 无边界解析共享节：ImageSize/PE 头/重定位全不校验 |
| P0-2 | P0 | `drvmap.cpp` KDUPagePatchCallback / KDUpMapDriverPhysicalBruteForce；`dsefix.cpp` KDUControlDSE2 | 物理暴力写：无归档、无校验、无回滚，覆盖匹配页页首 2KB |
| P0-3 | P0 | `drvmap.cpp` KDUpMapDriverPhysicalTranslate ~883-909 / KDUpMapDriverDirectVM ~1150-1200 | 超时回滚与仍在执行的 stager 竞态 |
| P0-4 | P0 | `shellcode.cpp` ScAllocate 1830-1978；`kduprov.cpp` 818-834；`drvmap.cpp` 1212 | Debug 构建无硬性阻断，会把测试导入表 shellcode 注入内核 |
| P1-1 | P1 | `shellmasm.asm` 69-74；`dsefix.cpp` 838-839 | DSE shellcode 用 8 字节写 4 字节 `g_CiOptions` |
| P1-2 | P1 | `drvmap.cpp` KDUpMapDriverDirectVM / PhysicalTranslate | 映射成功后不回滚 victim `.text`（2KB shellcode + 内核指针 + 句柄常驻） |
| P1-3 | P1 | `kduprov.cpp` 1146-1152 | HVCI 仅凭 DB 声明放行，未验证物理写路径在 HVCI 下可用 |
| P1-4 | P1 | `main.cpp` HwlMapImage ~260-315 | 输入 PE 校验不足，可半映射后执行零页 |
| P1-5 | P1 | `kduprov.cpp` 149-258 / 322-326 / 1294-1298；`sup.cpp` 2930-2993 | provider 驱动落盘 `%TEMP%\*.tmp` + 随机服务键；写失败/打开失败时驱动、键、文件全部残留 |
| P1-6 | P1 | `kduprov.cpp` 303-309、1349；`victim.cpp` 686-696 | 把“先前已加载”的实例当作 KDU 实例卸载/删键，甚至删真实 `System32\drivers\<Name>.sys` |
| P1-7 | P1 | `victim.cpp` VppBuildVictimPath 247-370 | 伪装文件名与驱动内部对象名/签名不一致，且写入 `System32\drivers` |
| P1-8 | P1 | `shellcode.cpp` ScDispatchRoutineV3 740-921；`shellcode.cpp` 1666-1767 | V3 驱动对象：`OBJ_PERMANENT` 常驻 `\Driver`、虚构注册表路径、硬编码 objectSize |
| P1-9 | P1 | `main.cpp` 409-413；`kduprov.cpp` 1182-1192 | 环境变量配置 + `SeLoadDriver/SeDebug` 从不关闭 |
| P1-10 | P1 | `drvmap.cpp` 189-433；`main.cpp` HwlReleaseNtoskrnl 468-475；`shellcode.cpp` ScAllocate | 命名 section、`ntoskrnl.exe` 进入用户态模块表、RWX 缓冲 |
| P1-11 | P1 | `shellcode.cpp` ScSizeOfProc 1370-1393 | 以“首个 0xC3”估算函数长度，重构即静默截断 shellcode |
| P1-12 | P1 | `sym.cpp` 158-279 | 符号链路联网 `msdl.microsoft.com`、写 `%TEMP%\Symbols`、从 CWD 载 DLL |
| P2-1 | P2 | `sup.cpp` supUnloadDriver 1045-1083；`victim.cpp` 438-457 | 为“卸载”而创建服务键；强制卸载失败后遗留空键 |
| P2-2 | P2 | `victim.cpp` VpQueryInformation 961-964、1038-1041 | 缺签名/缺模块时返回 TRUE 且输出零值，后续会在 RVA 0 打补丁 |
| P2-3 | P2 | `ps.cpp` KDUGetEprocessOffsets 474-556 等 | EPROCESS 偏移硬编码、无对象校验、存在版本缺口 |
| P2-4 | P2 | `sup.cpp` supCreatePteHierarchy 3655-3696 | 只支持 4 级页表，与 pagewalk 的 LA57 支持不一致 |
| P2-5 | P2 | `shellcode.cpp` 1201-1211；`compress.cpp` EncodeBuffer | 混淆密钥=池标签；映射镜像保留完整 PE 头 |
| P2-6 | P2 | `shellcode.cpp` 1264-1280、846-921 | WorkItem / rawExAlloc / DriverName 的池泄漏 |
| P2-7 | P2 | `shellcode.cpp` ScAllocate；`sup.cpp` supAllocateLockedMemory | 用 RWX + VirtualLock 存放内核 shellcode |
| P2-8 | P2 | `main.cpp` 504-514 | 退出时销毁 `HWIDLOAD_DB` 指向的文件（可能毁掉用户数据库） |
| P2-9 | P2 | `sup.cpp` supLoadDriverEx 984-1005 | `STATUS_OBJECT_NAME_EXISTS` 被当成功，随机名失败后回退 canonical |
| P2-10 | P2 | `dsefix.cpp` 801-903 | `enumParams` 未初始化；不校验 `ccPagesModified`/写返回值即宣布成功 |
| P2-11 | P2 | `ps.cpp` KDUControlHandleAccess 937-1108 | 句柄表项无对象有效性校验，可写入已释放对象 |
| P2-12 | P2 | `sup.cpp` supDetectMsftBlockList 3458-3546 | 持久化关闭微软易受攻击驱动黑名单（当前不可达） |
| P2-13 | P2 | `sup.cpp` supSecurelyDeleteFile 2930-2993 | 单遍覆写 + 失败静默；无 POSIX 语义删除 |
| P2-14 | P2 | `sup.cpp` supEnumeratePhysicalMemory 3374-3446 | 对“Physical Memory”资源逐页全量读写，耗时/风险无上界 |
| P2-15 | P2 | `dsefix.cpp` KDUQueryCiEnabled 352-375 | `SizeOfImage < 4` 时下溢、模式扫描无界 |
| P2-16 | P2 | `victim.cpp` 170-175 等静态状态 | 同进程二次 VpCreate 复用上次的路径/服务名/基名 |
| P3-1 | P3 | `drvmap.cpp` KDUpFindCodeCave 129-179 | 未排除重定位目标、未校验 VirtualSize/可执行属性 |
| P3-2 | P3 | `drvmap.cpp` 592-624 | 5 字节 jmp 可能跨页 |
| P3-3 | P3 | `drvmap.cpp` 554-649 | 4KB 栈缓冲 + 每页 printf |
| P3-4 | P3 | `drvmap.cpp` 1272-1280 | `DispatchRva`/`ArbitraryData` 联合体别名 |
| P3-5 | P3 | `ps.h:54` | `MAX_THREADS` 定义了线程数上限但从未使用 |
| P3-6 | P3 | `sup.cpp` supMapPhysicalMemory | `viewSize` 未页对齐，依赖内核取整 |
| P3-7 | P3 | `idrv/dbk.cpp` 605-660 | `DbkControlDSE` 恒返回 FALSE；缺 `shellSize < 20` 保护（跨模块） |
| P3-8 | P3 | `shellcode.cpp` ScGetBootstrapSizes 1403-1411 | 尺寸自检未接入构建/CI |
| P3-9 | P3 | `kduprov.cpp` 454-540 | 修改 provider 设备 DACL（live object） |
| P3-10 | P3 | `victim.cpp` 300-306 | “检查不存在→写入”的 TOCTOU |

---

## 3. P0 详细分析

### P0-1 内核 shellcode 对共享节数据零校验

**证据（V1，`Source/Hamakaze/shellcode.cpp:1199-1310`；V2 在 990-1117；V3 在 670-921；V4 的 loader 在 480-600，结构相同）**

```c
1204    rsz = PayloadHeader->ImageSize;          // 来自共享节，用户态可写
1205    ptr = (PUCHAR)pvSharedSection + sizeof(PAYLOAD_HEADER_V1);
1207    while (rsz--) { *ptr ^= k; ... }         // 无 SectionViewSize 上界
1213    img = ...; dosh = (PIMAGE_DOS_HEADER)img;
1215    fileh = (PIMAGE_FILE_HEADER)(img + sizeof(DWORD) + dosh->e_lfanew);  // e_lfanew 未校验
1217    isz = popth->SizeOfImage;                // 未校验 <= 视图大小
1222    rawExAlloc = ExAllocatePoolWithTag(NonPagedPool, isz + PAGE_SIZE, ...); // ULONG 溢出
1238    if (off && rsz && off + rsz <= isz)       // off+rsz 可回绕
1243    for (off = 8; off < rel->SizeOfBlock; ...) // SizeOfBlock==0 → c 不前进
1247    c += rel->SizeOfBlock;
1256    __movsb(exbuffer, img, isz);             // 无实际分配长度校验
```

**触发条件**
- 输入驱动头被截断/损坏，或 `SizeOfImage` 与真实数据长度不一致（`HwlMapImage` 只校验 `>0` 与 `<=128MB`）；
- 或映射窗口内任意管理员进程通过 section 名打开并改写 `ImageSize`/PE 头/重定位表（`KDUStorePayloadInSection` 创建的命名 section 对 SYSTEM+Administrators 可写）。

**影响范围**
- `isz + PAGE_SIZE` 溢出 → 分配极小池块，随后 `__movsb` 写入 `isz` 字节 → **非分页池越界写**（0x50/0x1A/0xD5/0x19）；
- `e_lfanew`/重定位 `VirtualAddress` 越界 → 共享节视图外读写；
- `SizeOfBlock == 0` → `c` 不增长、`rel` 不前进 → **内核态死循环**（软挂起/看门狗）；
- `isz` 为 100MB 级 → 非分页池巨大分配（失败路径未处理为明确错误）。

**修复优先级**：立即。这是唯一一处“把用户可控数据直接当内核指针/长度使用”的地方。

**建议修法（不改语义）**
1. 在解码前校验：`ImageSize == isz`（由用户态写入头的同一个值）且 `ImageSize <= SectionViewSize - sizeof(header)`，否则置 `STATUS_INVALID_PARAMETER` 并退出（现有 `IoStatus` 机制已能把错误带回用户态）。
2. 校验 `dosh->e_magic == IMAGE_DOS_SIGNATURE`、`e_lfanew < isz - sizeof(NT_HEADERS)`、`popth->Magic == 0x20B`、`isz >= sizeof(IMAGE_NT_HEADERS)`、`isz <= 64MB`、`isz <= SectionViewSize - header`。
3. 重定位循环改为严格版本：`VirtualAddress + SizeOfBlock <= isz`、`SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)`、每个 entry 的 `VirtualAddress + (offset&0xFFF) + 8 <= isz`；用 `c += SizeOfBlock` 前检查 `SizeOfBlock != 0`。
4. 分配用 64 位计算：`ULONG64 allocSize = (ULONG64)isz + PAGE_SIZE;` 并在 `allocSize > KDU_MAX_MAPPED_IMAGE` 时失败。
5. 建议在用户态侧就把 `ImageSize`、`SectionViewSize`、PE 校验结果写成一组“期望值+校验和”，shellcode 只做等值比较（避免在 ring0 里重复实现 PE 校验逻辑）。

### P0-2 物理暴力写入原语无归档/校验/回滚

**证据**
- `Source/Hamakaze/drvmap.cpp:554-649` `KDUPagePatchCallback`：命中签名后
  - 不跨页：把 `cbPayload`（2048B）写到 `Address + DispatchHandlerPageOffset`；
  - 跨页：在 dispatch 处写 5 字节 jmp，并把 2048B 写到**物理页页首**（覆盖页内前 2KB，包括无关函数）；
  - 只 `printf_s` 写失败，仍返回 FALSE 继续枚举；**从不保存原字节**。
- `Source/Hamakaze/drvmap.cpp:935-997` `KDUpMapDriverPhysicalBruteForce`：`bSuccess` 仅由事件超时决定；无写后读校验、无回滚。
- `Source/Hamakaze/dsefix.cpp:787-915` `KDUControlDSE2`：同样的 callback；`supEnumeratePhysicalMemory` 成功即宣布 “DSE patch executed successfully”，完全不看 `ccPagesModified` 与 `VpExecutePayload` 的返回值。

**触发条件**：provider 带 `PhysMemoryBruteForce`（或 DSE2 被调用）；签名较短/泛化导致命中多页；victim 卸载失败（`NoUnloadSupported` 或仍被占用）。

**影响范围**
- 被覆盖的页可能是其他驱动的 `.text`、文件系统缓存页或已释放池页；victim 之后被卸载时这些页会重新分配 → **执行被破坏的代码**（0x50/0x1A）；
- 文件缓存页被改写 → 被删除的 `.sys` 在内存中的副本与磁盘不一致（若之后回写更糟）；
- DSE 场景下“报告成功但未改到”会误导后续决策（例如以为 DSE 已关而继续加载未签名驱动）。

**修复优先级**：立即（该路径一旦被选中就是大范围物理写）。

**建议修法**
1. 引入 `KDU_PATCH_RECORD { ULONG64 PhysAddr; UCHAR Original[2048]; ULONG Length; }` 记录表（堆分配，上限 8 条），命中即归档；失败/超时/卸载前统一回滚。
2. 每页写后立即读回比对；不一致记 `ccPagesWriteFailed`，并把整体结果置失败。
3. 命中页数超过阈值（如 4）视为签名失效，**中止**而不是继续写全内存。
4. 不再覆盖页首：优先用 translate 路径；必须 brute-force 时只在 dispatch 处写 5 字节 jmp，并把 payload 放进页内**尾部**填充区（页尾通常是指令对齐填充）。若空间不足则跳过该页并计数。
5. `KDUControlDSE2` 的返回值改为 `(ccPagesModified > 0 && writeVerified && VpExecutePayload succeeded)`；`enumParams` 先 `RtlSecureZeroMemory`。

### P0-3 超时回滚与仍在执行的 stager 竞态

**证据**
- `Source/Hamakaze/drvmap.cpp:883-909`（PhysicalTranslate）与 DirectVM 的对应片段：`WaitForSingleObject(event, 5s)` 超时后，把 `wroteStager/wroteEntry` 的原字节写回。
- 此时 shellcode 可能卡在 `ZwMapViewOfSection` / `ExAllocatePoolWithTag`（大镜像）或仅是被调度延迟；它在**原地执行**，而回滚把正在执行的指令流改成原字节/零。

**触发条件**：慢速存储、低内存、宿主机负载高、驱动镜像较大（非分页池分配慢）、事件超时临界。

**影响范围**：`0x50`/`0x1A`/`0x7E`（取指异常）；且线程可能已被创建，回滚会让线程入口指向被恢复的代码（更隐蔽的后续崩溃）。

**修复优先级**：立即（低概率但可复现，且与“绝不蓝屏”硬要求冲突）。

**建议修法**
1. 只在“可证明 stager 从未开始执行”时回滚：例如 `VpExecutePayload` 打开设备失败、或 victim 设备不存在。只要 dispatch 可能被调用过，就不回滚，改为“保持补丁并在失败时不卸载 victim / 或标记需重启”。
2. 需要回滚时，先确认 stager 已结束：由 shellcode 在 `IoStatus` 之外再写一个 `StageState`（0=未开始、1=执行中、2=完成），并在完成后写入完成的 tag；用户态只回滚 `StageState==0` 的情况。
3. 把 5s 超时改为“先轮询 StageState，再按总时长（如 30s）判定失败”，失败时不回滚、仅报告。

### P0-4 Debug 构建无硬性阻断

**证据**
- `Source/Hamakaze/kduprov.cpp:818-834` `KDUProviderVerifyActionType`：`#ifdef _DEBUG` 直接 `return TRUE`（绕过全部前置检查）。
- `Source/Hamakaze/shellcode.cpp:1830-1978` `ScAllocate`：Debug 下 `ScBuildShellImportDebug` 用测试桩替换真实内核 API，并调用 `ScDispatchRoutineDebugSelector` 在用户态“试跑”。
- `Source/Hamakaze/drvmap.cpp:1212` `KDUMapDriver`：**没有任何 `_DEBUG` 拒绝逻辑**。Debug 构建会把这套“测试导入表”shellcode 写进 victim 的 `.text`。

**触发条件**：Debug 配置构建 + 正常映射一次。

**影响范围**：victim dispatch 跳入内核地址空间后调用用户态测试桩地址 → 必然蓝屏（100% 可复现）。

**修复优先级**：立即（一行 `#ifdef _DEBUG` 即可消除，属于构建安全）。

**建议修法**：在 `KDUMapDriver`、`KDUpMapDriver*` 入口加 `_DEBUG` 直接失败（与 `KDUControlDSE2` 一致）；`KDUProviderVerifyActionType` 的 debug 直通改为“仅允许只读动作”。

---

## 4. P1 详细分析

### P1-1 DSE shellcode 8 字节写 4 字节变量

`Source/Hamakaze/shellmasm.asm:69-74`：

```asm
BaseShellDSEFix PROC
    mov rax, 01122334455667788h ;Address
    mov rcx, 08877665544332211h ;Value
    mov qword ptr[rax], rcx      ; ← 8 字节
    ret
```

`g_CiOptions` 是 `ULONG`（4 字节）。`dsefix.cpp:838-839` 把 `DSEValue`（`ULONG`）零扩展后写 8 字节，因此：

- 相邻 4 字节 CI 全局被清零（可能是 padding，也可能是 `g_CiPolicyState`/其他策略变量）→ 行为不可预期；
- 若 `g_CiOptions` 恰好位于页尾 4 字节内，8 字节写跨页 → 相邻页不可写时 `0x1A`；
- `tests/test_dsefix.cpp` 的 `KDUTestDSE` 与 `idrv/dbk.cpp:620-630` 复用同一模板，问题相同（跨模块，需同步修）。

**触发**：调用 DSE 动作（当前无 CLI，不可达；恢复 CLI 即生效），且 `g_CiOptions` 相邻 4 字节非填充或位于页尾。**影响**：CI 相邻全局被清零 → 策略状态异常；跨页写 → `0x1A`。**优先级**：P1（修复成本极低）。

**修复**：把 `mov qword ptr[rax], rcx` 改为 `mov dword ptr[rax], ecx`（或只写低 4 字节），并把 `DSEValue` 类型与 `g_CiOptions` 对齐；`shellSize` 断言保持 ≥ `0xC + 4`。

### P1-2 映射成功后不回滚 victim `.text`

`KDUpMapDriverPhysicalTranslate` 只在失败时恢复；`KDUpMapDriverDirectVM` 成功路径完全保留 2KB 的 `SHELLCODE` 结构（含 `Import` 表里的 ntoskrnl 指针、section handle、event handle、pool tag）。随后 `VpRelease` 卸载 victim；若卸载失败（`NoUnloadSupported`、文件占用），这段“带内核指针的 shellcode + 可疑句柄”会一直留在已加载驱动的可执行段中，任何内存扫描/完整性校验都能直接命中。

**触发**：每次成功映射；若 victim 卸载失败则条件变为“必现”。**影响**：已加载驱动 `.text` 中出现非镜像内容 + 内核函数指针 + 句柄值，足以定性；`NoUnloadSupported` 时永久保留。**优先级**：P1（反取证收益仅次于 P1-5/P1-6）。

**修复**：事件 signal 之后（stager 已完成，见 P0-3 的顺序保证）把原始字节写回；原始字节来源就用用户态映射的 `VictimImage` 同 RVA 内容（`KDUpFindCodeCave`/dispatch 处都可直接取）。同时把 `SHELLCODE` 结构在写入前做“最小化”：`Import` 表移到单独的内核池页（或执行后立即清零）。

### P1-3 HVCI 只信 DB 声明

`kduprov.cpp:1146-1152` 仅检查 `provLoadData->SupportHVCI`，而映射路径实际是“物理写内核代码页”。HVCI 的 SLAT W^X 会对可执行页写入产生拦截甚至 bugcheck；DB 标记来自 `drv64.dll`（另一 Agent 维护），一旦标记错误，映射必然失败或蓝屏。

**触发**：HVCI 开启 + provider 在 DB 中被标记为 `SupportHVCI`，但其映射原语实际写内核代码页。**影响**：映射失败（可接受）或 HVCI 完整性违例 `0x1A`（不可接受）。**优先级**：P1（需 VM 实测确认）。

**修复**：对 `ActionTypeMapDriver` 增加运行期自检：先做一次 1 字节“写入-读回-恢复”探测到一段只读内核页（例如 `ntoskrnl` 的 `.rdata` 末尾），失败则直接拒绝映射并返回明确错误；把结果写入 `KDU_CONTEXT` 供 provider 选择路径。`[需VM]` 在开启 HVCI 的 Win11 上验证。

### P1-4 输入 PE 校验不足

`main.cpp` `HwlMapImage`：

- `SizeOfHeaders == 0` 未拒绝 → 头部一个字节都不复制，`imageBase` 全零，随后 `KDUStorePayloadInSection` 里 `RtlImageNtHeader(ImageBase)` 返回 NULL，`ntHeader->OptionalHeader` 直接解引用（用户态 AV，靠 `__try` 兜底成 `-1`，退出码语义丢失）；
- 节表读取未校验 `e_lfanew + sizeof(NT_HEADERS) + NumberOfSections*sizeof(SECTION_HEADER) <= DataSize` → 越界读节头；
- 节复制失败走 `break`（静默）→ 部分节为空，入口点可能落在零页 → 内核执行 `0x00` → 蓝屏；
- 未校验 `AddressOfEntryPoint` 位于 `IMAGE_SCN_MEM_EXECUTE` 的节内。

**触发**：输入驱动被截断、`SizeOfHeaders=0`、节表越界或入口点在非可执行节。**影响**：用户态 AV（退出码语义丢失）或半映射镜像被执行 → 内核执行零页/数据页 → 蓝屏。**优先级**：P1（stdin 是主入口，畸形输入不可排除）。

**修复**：上述四项全部改为“硬失败 + 明确退出码”；`KDUStorePayloadInSection` 增加 `RtlImageNtHeader` 空指针检查；入口点必须落在已完整复制的可执行节内。

### P1-5 provider 驱动落盘与清理缺口

- `kduprov.cpp:1256-1258`：`supBuildRandomTempFile(L".tmp", ...)` → `%TEMP%\wXXXX.tmp`，且服务键 `ImagePath` 指向它。`driverquery`/Sysmon 里“内核驱动从 %TEMP% 的 .tmp 加载”是近乎决定性的特征。
- `kduprov.cpp:187-190`：`supWriteBufferToFile` 写失败时直接返回，**不删除半成品文件**；上层 `KDUProviderCreate:1294-1298` 只释放路径字符串 → 文件永久残留。
- `kduprov.cpp:322-326`：`KDUProvStartVulnerableDriver` 在“驱动已加载但设备打不开”时返回 FALSE；`ProviderState` 未置 `StateLoaded`，`KDUProviderCreate:1294-1298` 只释放路径字符串与 `Context` → **驱动仍加载、服务键仍在、`%TEMP%` 文件仍在**，且 `KDUProviderRelease` 不会被调用（Context 已置 NULL），三样残留都不会被清理。这是最糟糕的组合：一个没有文件名可关联的已加载驱动 + 一个指向残留文件的随机服务键。
- 无崩溃/被杀清理：`main` 的 `__finally` 只覆盖正常异常路径；进程被 `TerminateProcess`/断电时，`%TEMP%` 文件 + 服务键全部留下。

**触发**：provider 驱动写盘失败、`NtLoadDriver` 失败、设备打开失败，或进程被强杀/断电。**影响**：`%TEMP%` 驱动文件、随机服务键、已加载驱动三者残留（最坏情况三样齐全）。**优先级**：P1（最显著 IOC）。

**修复**：
1. 写失败/加载失败/打开失败三个分支都必须执行“卸载+删键+删文件”，用统一的 `KDUProvCleanup(ctx, reason)`，由 `KDUProviderRelease` 和错误分支共同调用（幂等）。
2. 落盘路径与命名策略与 victim 统一（`System32\drivers\<伪装名>.sys`，`ImagePath` 用 `\SystemRoot\System32\drivers\...`），并保证“文件名 = 服务名 = 设备名/驱动名”三者一致（见 P1-7）。
3. 用 `SetConsoleCtrlHandler` + `atexit` + 结构化异常兜底；删除失败时 `MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` 并改随机名。

### P1-6 误卸载/误删宿主既有驱动

- `kduprov.cpp:303-309`：设备对象已存在 → 视为“已加载”，`ServiceName` 保持空；`:401-405` 在释放时用 provider 的 canonical `DriverName` 调 `supUnloadDriver`，`:405` 成功后 `supRegDeleteKeyTree` 删除真实厂商服务键。**结果：把宿主机上正在运行的厂商驱动卸掉并删掉其服务键**（直到重启）。这既是稳定性事故，也留下“服务键被删 + 驱动被卸载”的时间线，反而更可疑。
- `victim.cpp:686-696`：`VpReleaseCallback` 的 else 分支在 `g_VictimFilePath` 为空时，按 canonical `Name` 卸载并删除 `C:\Windows\System32\drivers\<Name>.sys`。`KDUMapDriver` 在 `VpCreate` 失败后仍会调用 `VpRelease`，因此这条路径可达；若宿主机确实装有该名驱动文件（例如用户装的 Process Explorer 服务），会被**直接删除真实文件**。

**触发**：宿主机已加载同 provider 驱动（厂商软件常驻）；或 `VpCreate` 早期失败但 `VpRelease` 仍被调用且宿主机存在同名系统驱动。**影响**：正常厂商驱动被卸载、服务键被删、真实 `.sys` 被删 → 宿主功能中断 + 难以解释的时间线。**优先级**：P1（功能性事故 + 反取证副作用）。

**修复**：在 `KDU_CONTEXT`/victim 状态里显式记录 `LoadedByUs`（是否由本次进程加载）与 `FileWrittenByUs`（本次是否写过该路径）。只有两者为真才卸载/删键/删文件；否则只关闭句柄。这是本报告认为**最高收益、最低风险**的一条反取证/稳定性改动。

### P1-7 伪装名与驱动内部标识不一致

`victim.cpp:186-200` 用 `nvraid/amdsata/...` 作为落盘名，但被加载的是 Procexp 驱动：其 `DriverObject->DriverName`、设备名（`\Device\PROCEXP152`）、签名主体（Sysinternals）与文件名/服务名（`amdsata`）全部矛盾。任何一条“文件名↔签名/版本资源↔对象名”的交叉校验都能唯一命中；同时该文件写入 `System32\drivers`（需要管理员，且落盘事件被 Defender/USN 记录）。

**触发**：每次 victim 映射。**影响**：名字矛盾本身就是强关联证据；写系统目录放大审计面。**优先级**：P1（反取证方向性错误，收益为负）。

**修复（择一）**
- 优先：不再制造“名字矛盾”，选择内部名与文件名一致的受害驱动（或接受“%TEMP% + 真名”的弱伪装）；
- 或：在映射后立刻用内核写把 `\Device\<VictimName>`、`\Driver\<VictimName>` 之外的**不匹配痕迹**抹掉不现实（对象名在加载时已固定），因此更现实的是**只改文件名到与内部名一致**，把“伪装”放在目录与时间戳上，而不是名字上。
- 另外把 `System32\drivers` 落盘改为“可配置目录”，默认不写系统目录（写系统目录会触发更多审计）。

### P1-8 V3 驱动对象的常驻痕迹

`shellcode.cpp:756-757` 用 `OBJ_PERMANENT` 创建并插入 `\Driver\WfXXXX`：

- 该对象在 `ObMakeTemporaryObject` 之外无法删除，**重启前一直存在**；`NtQueryDirectoryObject(\Driver)` 或对象类型遍历可直接列出；
- `RegistryPath` 指向 `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\WsXXXX`，**该键从未被创建**（`ScStoreVersionSpecificData:1736-1741`），依赖注册表的驱动会 `DriverEntry` 失败；
- `objectSize = sizeof(DRIVER_OBJECT)+sizeof(DRIVER_EXTENSION)+40`（`:770-772`）是版本相关硬编码，注释已承认“assume 40 extra as on Win10”，未来 build 变化可能导致池块小于内核预期 → 池损坏；
- 失败路径（`ObCreateObject` 成功但 `ObInsertObject`/`ObReferenceObjectByHandle` 失败）不释放 `rawExAlloc`（`isz+PAGE_SIZE` 的非分页池）与 `ServiceKeyName` 缓冲。

**触发**：使用 V3 shellcode 映射（`HWIDLOAD_SC=3`）。**影响**：`\Driver\WfXXXX` 常驻可枚举；依赖注册表的驱动 `DriverEntry` 失败；未来 build 可能池损坏；失败路径池泄漏。**优先级**：P1（当前 V3 不是默认，但一旦使用即留下明确对象）。

**修复**：去掉 `OBJ_PERMANENT`（用一次 `ObReferenceObjectByHandle` 持有引用即可保活），成功后在 `DriverEntry` 返回且驱动已自建设备引用之后调用 `ObMakeTemporaryObject`；注册表路径改为传入一个**真实存在**的良性服务键（如 `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip`），而不是虚构随机键；`objectSize` 不能硬编码，改为按各 build 实测 `IopDeleteDriver` 的访问范围 + 64B 余量，并在 VM 上对每个支持的 build 做创建-删除压力验证；所有失败分支补 `ExFreePoolWithTag`。

### P1-9 进程级痕迹：环境变量与权限

- `main.cpp:409-413` 从 `HWIDLOAD_PROVIDER` / `HWIDLOAD_SC` 读配置；环境块可通过 `NtQueryInformationProcess(ProcessBasicInformation)` + PEB 读取，任何带 `PROCESS_VM_READ` 的进程/EDR 都能看到 `HWIDLOAD_*`，等于自报身份。
- `kduprov.cpp:1182-1192` 启用 `SE_DEBUG`/`SE_LOAD_DRIVER` 后**从不关闭**；`whoami /priv` 与内核 token 审计都能看到“一个非系统进程持有已启用的 SeLoadDriverPrivilege”。

**触发**：每次运行。**影响**：环境块可被任意带 `PROCESS_VM_READ` 的进程读取（`HWIDLOAD_*` 直接暴露工具身份）；token 权限状态异常可被规则命中。**优先级**：P1（低成本、高收益）。

**修复**：配置改为 stdin 尾部/命名管道/命令行后的二进制头；读入后覆盖 PEB 环境块中对应字符串（或 `RtlZeroMemory` 整块并重写保留项）。权限使用 `supEnablePrivilege(..., FALSE)` 及时关闭（或 `AdjustTokenPrivileges` 移除），失败也要尝试。

### P1-10 用户态对象与模块痕迹

- `KDUStorePayloadInSection`（`drvmap.cpp:189-433`）创建 `\BaseNamedObjects\{GUID}` 命名 section。名字毫无必要（句柄已通过 `SHELLCODE` 传给 shellcode），但它带来：`NtQueryDirectoryObject` 可枚举、任意管理员可打开改写（P0-1 的第二个触发条件）、以及“映射期间存在一个 RW 的大 section”这一特征。
- `KDUSetupShellCode`（`:443-544`）用 `LdrLoadDll` 把 `ntoskrnl.exe` 加载进本进程模块表；`HwlReleaseNtoskrnl` 只在 `main` 末尾调用，异常/被杀时不执行 → 模块表里留下 `ntoskrnl.exe`（对用户态进程是极强异常）。
- `ScAllocate` 用 `PAGE_EXECUTE_READWRITE` + `VirtualLock` 存放内核 shellcode（`sup.cpp` `supAllocateLockedMemory`）。这段内存从不需要在用户态执行（仅 Debug 试跑），RWX 私有内存是通用 EDR 规则。

**触发**：每次映射（对象存在期）；进程异常退出时 ntoskrnl 模块表残留。**影响**：命名 section 可枚举/可改写（叠加 P0-1）；`ntoskrnl.exe` 出现在用户态模块表是极强异常；RWX 内存是通用检测项。**优先级**：P1（攻击面 + 痕迹双收益）。

**修复**：`NtCreateSection` 传 `NULL` ObjectAttributes（无名 section），删除 `supCreateSystemAdminAccessSD` 调用；把 ntoskrnl 解析改为 `CreateFileMapping`+`MapViewOfFile` 的私有映射（不调用 `LdrLoadDll`），并从映射中解析导出表（`supGetProcAddress` 已有 `LdrGetProcedureAddress` 依赖，需要换实现）；shellcode 缓冲改 `PAGE_READWRITE`，仅 Debug 分支 `VirtualProtect` 成 RWX。

### P1-11 `ScSizeOfProc` 的截断风险

`shellcode.cpp:1370-1393`：反汇编直到遇到 `*p == 0xC3`（ret）。任何在函数中部引入的 `ret`（早期返回、`__finally` 优化、编译器插入的 tail call）都会让 `procSize` 变小，且 `ScAllocate` 只校验“不超过 bootstrap 大小”，**不会失败**，注入的是半截 shellcode → 内核垃圾执行。

**触发**：维护者给任一 `ScDispatchRoutine*` 增加早期返回，或更换编译器/优化级别导致代码布局变化。**影响**：静默注入半截 shellcode，映射后内核执行残缺指令流 → 蓝屏或随机行为，且无任何错误提示。**优先级**：P1（长期维护风险）。

**修复**：改为构建期生成尺寸（MASM 里用 `ScDispatchRoutineV1End` 标签 + `offset`），或运行时用 `RtlLookupFunctionEntry`/异常目录确定范围，并加 `C_ASSERT`；把 `ScGetBootstrapSizes` 接入 CI 单测（当前无人调用）。

### P1-12 符号链路（若 DB 打开 `UseSymbols`）

`sym.cpp:238-241` 搜索路径固定为 `srv*%TEMP%\Symbols*https://msdl.microsoft.com/download/symbols` → 联网下载 + `%TEMP%\Symbols` 落盘（网络与文件双痕迹）；`sym.cpp:169-196` 从**当前目录**加载 `dbghelp.dll`/`symsrv.dll`（DLL 劫持面，KDU 以高权限运行）。

**触发**：DB 中 provider 带 `UseSymbols` 且走 `KDUProviderCreate`（与动作类型无关，映射动作也会初始化）。**影响**：外联微软符号服务器（网络侧可观测）、`%TEMP%\Symbols` 目录残留、CWD DLL 劫持可致提权；另外 `symInit()` 失败会让 `KDUProviderCreate` 直接 `break`，即“当前目录没有 dbghelp.dll”就会让该 provider 完全不可用。**优先级**：P1（安全 + 痕迹 + 可用性）。

**修复**：映射动作永不初始化符号；需要时用本地路径（无 `srv*`）、临时目录用 `FILE_ATTRIBUTE_TEMPORARY` 并在结束时删除；`LoadLibraryEx(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` 或显式 `System32` 路径 + 签名校验。

---

## 5. P2 详细表

| ID | 触发条件 | 影响范围 | 修复方案 |
|---|---|---|---|
| P2-1 `sup.cpp` supUnloadDriver 1045-1083、`victim.cpp` 438-457 | 对“不存在的服务”调用卸载（强制卸载 victim、失败后的清理） | 会先**创建**一个只有 Type/Start/ErrorControl 的空 `Services\<name>` 键；卸载失败则不删。若该名属于真实服务，还会覆盖其原有值 → 注册表残留 + 厂商配置被改 | 先 `NtOpenKey` 探测；`supxCreateDriverEntry` 只在实际加载时写 `ImagePath`；通过 out 参数返回“本次是否创建”，调用方只删自己建的键 |
| P2-2 `victim.cpp` VpQueryInformation 961-964、1038-1041 | DB 中 victim 无 `DispatchSignature`；或模块名未命中 | 返回 TRUE 且输出全零，`dispatchOffset=0` 通过 `+5<=ImageSize` 检查 → 在 victim 的 PE 头页打 jmp/写 2KB（该页通常不可执行），映射必然失败，且失败前已改动 victim 头页 | 两种情况都返回 FALSE 并 `SetLastError(ERROR_NOT_FOUND)`；`KDUMapDriver` 增加 `dispatchOffset >= sizeof(IMAGE_DOS_HEADER)` 下限 |
| P2-3 `ps.cpp` KDUGetEprocessOffsets 474-556 | 已覆盖 build 的累积更新改变了 EPROCESS 布局（同 build 号） | `KDUControlProcessProtections` 直接写 `Eprocess+offset` 1 字节，可能改写任意字段 → 蓝屏或保护失效；`KDUControlProcessMitigationFlags` 同样写 4 字节×2 | 写前读 1 字节核对 `PS_PROTECTION` 合法位型、写后读回；对 `26100/26200` 后续修订回归；把偏移表与 build 修订号一起版本化 |
| P2-4 `sup.cpp` supCreatePteHierarchy 3655-3696 | 启用 5 级分页（`g_UseLA57`）且使用 Lenovo provider 的 PTE 路径 | 按固定 4 级公式算 PTE/PDE/PPE/PXE，与内核 `MiGetPteAddress` 不一致 → 写错 PTE/页 → 蓝屏或静默写坏内存 | `g_UseLA57` 时改用 5 级公式或直接禁用该 provider 的 PTE 路径；增加“PTE 内容回读合理性”校验 |
| P2-5 `shellcode.cpp` 1201-1211、`compress.cpp` EncodeBuffer | 内核池/内存取证 | 混淆密钥 = `MemoryTag`，同时以池标签形式出现在池头、又写进 `ShellCode->Tag`，可被直接还原；映射镜像保留 `MZ`/PE 头/节名 | `DriverEntry` 前擦除 PE 头与节名；section 关闭前 `RtlSecureZeroMemory`；tag 每轮从观测集合随机，密钥与 tag 解耦 |
| P2-6 `shellcode.cpp` 1264-1280、846-921 | V1/V2 每次映射；V3 的失败分支 | `WorkItem`（48B）、失败路径 `rawExAlloc`（`isz+4KB`）、`ServiceKeyName`/`DriverName` 缓冲泄漏；反复映射可耗尽非分页池 | 失败分支逐一 `ExFreePoolWithTag`；成功路径把不再需要的缓冲释放 |
| P2-7 `shellcode.cpp` ScAllocate、`sup.cpp` supAllocateLockedMemory | 每次映射（用户态存在期） | RWX 私有内存 + `VirtualLock`，是通用 EDR 规则；该内存从不需要在用户态执行 | 改为 `PAGE_READWRITE`；仅 Debug 分支 `VirtualProtect` 成 RWX |
| P2-8 `main.cpp` 504-514 | 调用方把共享数据库路径传给 `HWIDLOAD_DB` | 退出时零覆写并删除该文件 → **用户数据被销毁** | 只删除“本进程创建的临时副本”；或 `MoveFileEx` 改名而不是销毁原文件 |
| P2-9 `sup.cpp` supLoadDriverEx 984-1005 | 驱动对象已存在但设备未创建；随机名加载失败后回退 canonical | `STATUS_OBJECT_NAME_EXISTS` 被当成功 → 本次创建的键与 `%TEMP%` 文件成为孤儿；回退 canonical 会先建键再改名 | 明确定义“本次加载”的语义，统一按“本次创建者”清理；回退路径先删随机键再加载 canonical |
| P2-10 `dsefix.cpp` 801-903 | 调用 DSE2 | `enumParams` 未初始化（结构体新增字段即 UB）；以枚举返回值作为成功判据，误报“DSE patch executed successfully” | `RtlSecureZeroMemory` + 校验 `ccPagesModified > 0`、写后读回、`VpExecutePayload` 结果 |
| P2-11 `ps.cpp` KDUControlHandleAccess 937-1108 | 句柄在“查表→写表项”之间被关闭；或传入缓存 `ProcessHandleTable` 后表结构变化 | 写入已释放/错误表项 → 池破坏或修改错误句柄权限 | 写前 `ObReferenceObjectByHandle` 校验句柄与对象类型；不跨句柄操作缓存表指针；同一临界区内完成查表+写 `[需VM]` |
| P2-12 `sup.cpp` supDetectMsftBlockList 3458-3546 | 启用该休眠能力（当前不可达） | 把 `CI\Config\VulnerableDriverBlocklistEnable` 持久置 0 且不恢复 → 系统级削弱 + 明确攻击意图的注册表痕迹 | 删除该能力，或仅在本次运行内临时禁用并注册恢复回调 |
| P2-13 `sup.cpp` supSecurelyDeleteFile 2930-2993 | 卸载后删除 provider/victim 文件 | 单遍 0 覆写（SSD/日志 FS 不保证）；失败仅返回 FALSE 无人检查；驱动仍映射时 `CreateFile` 必然失败 | `SetEndOfFile(0)` → `NtSetInformationFile(FileDispositionInformationEx, DELETE\|POSIX_SEMANTICS)`（Win10 1709+），失败再 `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)`；调用方检查返回值 |
| P2-14 `sup.cpp` supEnumeratePhysicalMemory 3374-3446 | 选择 brute-force provider 或 DSE2 | 遍历 `HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory` 的每一页；16GB ≈ 400 万次驱动 IOCTL，且不区分 RAM/保留区，耗时可达数十分钟 | 只遍历 `CmResourceTypeMemory` 并跳过非 RAM 区段；批量读（每次 1MB）；加总时长上限和进度输出 |
| P2-15 `dsefix.cpp` KDUQueryCiEnabled 352-375 | 损坏/异常的 CiEnabled 镜像（或解析所得 `SizeOfImage` 过小） | `SizeOfImage - sizeof(DWORD)` 在 `< 4` 时下溢 → 超大循环/越界读（用户态 AV） | 先判 `SizeOfImage >= sizeof(DWORD)`，限定扫描范围，校验 `rel` |
| P2-16 `victim.cpp` 170-175 等静态状态 | 同一进程内二次 `VpCreate`（`KDUMapDriver` 与 `KDUControlDSE2` 都可能调用） | 复用上次的 `g_VictimServiceName/g_VictimFilePath/g_VictimBaseName` → 二次调用会操作上一次的文件/服务名，清理错对象 | 状态随 `KDU_VICTIM_PROVIDER` 存放，或每次 `VpCreate` 先清零 |

---

## 6. P3 要点（简）

1. `KDUpFindCodeCave` 只找 `0x00/0xCC` 填充串，未排除“重定位目标落在 cave 内”（写 shellcode 后再被内核加载器重定位覆盖会破坏）也未校验 section 的 `VirtualSize` 与 `IMAGE_SCN_MEM_EXECUTE`；cave 未做 16 字节对齐（非必需）。
2. 跨页分支的 5 字节 jmp 在 `DispatchPageOffset` 接近页尾时自身跨页；payload 写在页首也会覆盖无关函数（见 P0-2）。
3. `KDUPagePatchCallback` 的 `UCHAR buffer[PAGE_SIZE]` 在栈上 + 每页 `printf_s`，全内存扫描时日志巨大、耗时可到数十分钟。
4. `Context->DispatchRva` 与 `Context->ArbitraryData` 是同一 union 成员（`drvmap.cpp:1272-1280`），任何未来给 `ArbitraryData` 赋值的调用都会意外触发 dispatch 覆盖。
5. `ps.h:54` 的 `MAX_THREADS` 只有定义、没有任何使用（本应作为 `KDUOpenAndPatchThreads` 的线程数上限）。
6. `supMapPhysicalMemory` 的 `viewSize = (PhysicalAddress - offset) + NumberOfBytes` 未页对齐，依赖 `NtMapViewOfSection` 取整；建议显式 `ALIGN_UP` 并检查返回值。
7. `idrv/dbk.cpp:605-660` 的 `DbkControlDSE` 从未把 `bResult` 置 TRUE（永远失败），且未做 `shellSize < 20` 的 offset 保护——与 `dsefix.cpp` 的实现已漂移，需与 P1-1 一起统一。
8. `ScGetBootstrapSizes` 无人调用；测试工程未接入构建流水线，P1-11 的截断无法被自动化发现。
9. `KDUProviderPostOpen` 修改 provider 设备 DACL（`kduprov.cpp:454-540`）：只影响内存对象，但会改变同机其他进程对该设备的访问能力；若 provider 是厂商自用驱动，可能影响其自身服务。
10. `VppBuildVictimPath` 的“检查文件不存在→稍后写入”存在 TOCTOU；同时 `KDUProvIsAlreadyLoaded` 以设备对象存在性判断“已加载”，存在竞态与误判（设备未创建但驱动已加载时会重复 `NtLoadDriver`）。

---

## 7. 反取证现状评估

### 7.1 痕迹链路（按时间顺序）

| # | 环节 | 当前位置 | 产生的痕迹 | 现有处理 | 缺口 |
|---|---|---|---|---|---|
| 1 | kdu.exe 启动 | — | Prefetch、AppCompatCache、Sysmon 1、命令行（空）、**环境变量 `HWIDLOAD_*`**、令牌中已启用的 `SeLoadDriverPrivilege` | 清空 stdio | 环境变量/权限（P1-9） |
| 2 | 加载 `drv64.dll` | `KDUProviderLoadDB` | 文件读取、Sysmon 7、模块表 | 末尾安全删除 DB 文件（可能毁数据，P2-8） | 无崩溃清理 |
| 3 | provider 驱动落盘 | `kduprov.cpp:1256` | `%TEMP%\wXXXX.tmp` 创建/写入、Defender 扫描、USN/MFT | 卸载后覆写删除 | 扩展名/路径（P1-5）、写失败残留、被杀残留 |
| 4 | 服务键 + `NtLoadDriver` | `sup.cpp:937-1008` | `Services\sXXXX`（随机名、无 DisplayName、ImagePath 指向 %TEMP%）、Sysmon 6（ImageLoaded/Signature）、CI 3033/3077（若签名/黑名单异常）、`PsLoadedModuleList` 临时条目、**`MmUnloadedDrivers` 永久条目** | 卸载时删键（失败时 `KDUProvStopVulnerableDriver:414-423` 兜底） | 键内容不合常理；删除留下 hive slack；`MmUnloadedDrivers` 按项目政策不处理 |
| 5 | 打开设备 | `KDUProviderPostOpen` | live object DACL 变更 | 无 | 低风险 |
| 6 | victim 驱动落盘 | `victim.cpp:247-370` | `System32\drivers\<伪装名>.sys` 创建/写入、Defender、USN、Sysmon 11 | 卸载后覆写删除 | 名字/签名矛盾（P1-7）、写入系统目录 |
| 7 | victim 加载 | 同上 | Sysmon 6、CI 3033/3077、`MmUnloadedDrivers` | 卸载 + 删键 + 删文件 | 强制卸载失败时的空键（P2-1） |
| 8 | 映射准备 | `drvmap.cpp:189-544` | `\BaseNamedObjects\{GUID}` 命名 section、RWX+Locked 私有内存、**`ntoskrnl.exe` 进入用户态模块表** | 关闭句柄；末尾 `LdrUnloadDll` | 命名/权限（P1-10）、异常时不卸载 |
| 9 | 补丁 victim `.text` | `drvmap.cpp:719-1202` | 已加载驱动 `.text` 中出现 2KB shellcode（含 ntoskrnl 指针/句柄/tag） | 仅失败时回滚 | 成功不回滚（P1-2）、超时竞态（P0-3） |
| 10 | payload 执行 | `shellcode.cpp` | 非分页池中的完整 PE 镜像（MZ/节名）、V1/V2 系统线程、V3 永久 `\Driver\WfXXXX` | 无 | P2-5、P1-8 |
| 11 | 卸载 | `kduprov/victim` | 服务键删除（hive slack）、文件覆写删除（SSD/USN 残留）、`MmUnloadedDrivers` 新增条目 | 有 | P2-13、P2-1 |
| 12 | 异常/被杀 | — | 上述 3/4/6/7 全部残留 | `__finally` 仅覆盖正常路径 | 无 Ctrl+C/被杀清理 |

### 7.2 关键结论

1. **最强的单点痕迹不是内核，而是“文件+服务键”这一对**：`%TEMP%\*.tmp` 作为 `ImagePath`、随机服务名、无 DisplayName、加载后立刻卸载——这四件事组合起来几乎无法解释为正常行为。优先级最高。
2. **内核镜像本身已经相对干净**（不在 `PsLoadedModuleList`），但被两件事抵消：victim `.text` 不回滚（P1-2）与 V3 永久驱动对象（P1-8）。
3. **项目已明确不处理 `MmUnloadedDrivers`/`PiDDBCacheTable`**。这意味着“victim 加载过一次”必然留下可枚举记录。因此反取证策略应转向：
   - 尽量缩短 victim 生命周期、避免在关键机器上反复使用同一 victim；
   - 优先“无需 victim”的 provider（`NoVictim`）与“已加载 provider 复用”路径（但必须先修 P1-6 的误卸载）；
   - 用“名字/路径/时间线一致性”降低关联价值，而不是追求绝对无痕。
4. **当前代码在“进程异常终止”这一最常见的实战场景下没有任何清理**，这是与“卸载后清理残留”要求差距最大的一处。

---

## 8. 加固方案（按文件/函数，分阶段）

### 阶段 A：不修就会蓝屏（本迭代必须完成）

| 序 | 文件/函数 | 动作 |
|---|---|---|
| A1 | `shellcode.cpp` ScDispatchRoutineV1/V2/V3/V4-loader | 按 P0-1 增加全部边界校验；`ImageSize` 与用户态写入值等值校验；重定位严格校验；64 位分配计算；失败统一写 `IoStatus` 并 `IofCompleteRequest` |
| A2 | `drvmap.cpp` KDUPagePatchCallback / KDUpMapDriverPhysicalBruteForce / `dsefix.cpp` KDUControlDSE2 | 归档+读回校验+回滚；命中页数上限；payload 放页尾；DSE2 严格判据 |
| A3 | `drvmap.cpp` KDUpMapDriverPhysicalTranslate / DirectVM | 去掉“超时即回滚”，引入 `StageState` 三态；只在确定未执行时回滚 |
| A4 | `drvmap.cpp` KDUMapDriver；`kduprov.cpp` KDUProviderVerifyActionType；`shellcode.cpp` ScAllocate | `_DEBUG` 硬失败；ScAllocate 只允许 Release 路径构造 shellcode |
| A5 | `main.cpp` HwlMapImage；`drvmap.cpp` KDUStorePayloadInSection | PE 全量校验（SizeOfHeaders、节表、节复制、入口可执行）；`RtlImageNtHeader` 空检查 |

### 阶段 B：反取证收益最高（与 A 并行）

| 序 | 文件/函数 | 动作 |
|---|---|---|
| B1 | `kduprov.cpp` KDUProvExtractVulnerableDriver / KDUProvLoadVulnerableDriver / KDUProvStartVulnerableDriver / KDUProviderRelease / KDUProvStopVulnerableDriver | 引入 `LoadedByUs`/`FileWrittenByUs` 状态；统一的幂等 `KDUProvCleanup`；写失败删半成品；打开失败立即卸载+删键+删文件；不再误卸载既有实例（P1-5/P1-6） |
| B2 | `victim.cpp` VpReleaseCallback / VpCreateCallback | 仅在“本次写过/本次加载”时卸载与删除；删除 else 分支的 canonical 删除逻辑（P1-6） |
| B3 | `sup.cpp` supUnloadDriver / supxCreateDriverEntry | 先探测键是否存在；删除“为卸载而建键”；返回“是否本次创建”供调用方清理（P2-1） |
| B4 | `victim.cpp` VppBuildVictimPath / `kduprov.cpp` 落盘路径 | 文件名=服务名=设备名一致；`ImagePath` 用 `\SystemRoot\...`；默认不写 `System32\drivers`；`DisplayName`/`Group` 合理（P1-5/P1-7） |
| B5 | `sup.cpp` supSecurelyDeleteFile | `SetEndOfFile(0)` + `FileDispositionInformationEx(DELETE|POSIX)`；失败 `MoveFileEx(DELAY_UNTIL_REBOOT)`；返回值必须检查（P2-13） |
| B6 | `main.cpp` | `SetConsoleCtrlHandler` + `atexit` 清理；环境变量改为 stdin 头部/尾部配置并清除 PEB 中的字符串；末尾不销毁用户 DB（P1-9/P2-8） |
| B7 | `drvmap.cpp` KDUStorePayloadInSection / KDUSetupShellCode / `shellcode.cpp` ScAllocate | 无名 section；私有映射替代 `LdrLoadDll(ntoskrnl)`；RW 缓冲（P1-10） |
| B8 | `drvmap.cpp` 成功路径 | 事件 signal 后回滚 victim 原始字节（P1-2） |

### 阶段 C：内核镜像与 V3 对象（需要 VM 逐 build 验证）

| 序 | 文件/函数 | 动作 |
|---|---|---|
| C1 | `shellcode.cpp` ScDispatchRoutineV3 | 去 `OBJ_PERMANENT`；`DriverEntry` 成功后 `ObMakeTemporaryObject`；传入真实存在的服务键路径；`objectSize` 按各 build 实测调整并加余量；失败路径释放池（P1-8） |
| C2 | `shellcode.cpp` 所有版本 | `DriverEntry` 返回后擦除映射镜像的 PE 头/节名；`InitCode`/`BootstrapCode` 执行完自清零；`WorkItem`/缓冲释放（P2-5/P2-6） |
| C3 | `shellcode.cpp` ScSizeOfProc | 改为构建期尺寸 + `C_ASSERT`；`ScGetBootstrapSizes` 接入 CI（P1-11） |
| C4 | `shellcode.cpp` ScStoreVersionSpecificData | 注册表路径与驱动对象名的“真实性”策略统一（默认传现有键） |
| C5 | `ps.cpp` / `sup.cpp` PTE / `pagewalk` | EPROCESS 写入前校验（`PS_PROTECTION` 位型 + 读回）；LA57 时禁用 4 级 PTE 路径；为 `26100/26200/28000/29595` 补测（P2-3/P2-4） |
| C6 | `dsefix.cpp` + `shellmasm.asm` + `idrv/dbk.cpp` | DSE 改 4 字节写；统一模板与尺寸断言（P1-1/P3-7） |
| C7 | `sym.cpp` | 映射动作禁用符号；本地路径；安全 DLL 加载（P1-12） |

### 阶段 D：清理与卫生

- 删除不可达代码或加显式编译开关：`KDUControlDSE/DSE2`、`ps.cpp` 全部、`supDetectMsftBlockList`、`KDUDumpProcessMemory`、`provlist`。理由：减少二进制特征与误用面；若保留，必须在入口加“仅调试构建可用”的限制。
- `KDUControlDSE2` 的 `enumParams` 初始化、`DispatchRva/ArbitraryData` 拆分、`MAX_THREADS` 等死代码清理。
- `KDUProvIsAlreadyLoaded` 改为“驱动对象存在 + 服务键存在”双条件，减少误判。

---

## 9. 验证方案（必须做，且每项都要在快照上）

### 9.1 稳定性矩阵

> 下表的“期望”是**修复后的验收标准**。当前代码在执行以下前 2 行时就可能不满足（P0-1/P0-4），第 6-8 行明确不满足（P1-5/P1-6），可用作修复前后的对照基线。

| 场景 | 期望 |
|---|---|
| Win10 19045 / Win11 22631 / Win11 26100，默认 provider，映射正常驱动 ×100 | 0 蓝屏；每次 `!analyze` 无告警 |
| 输入驱动被截断/`SizeOfImage` 篡改，映射 ×20 | 明确失败（退出码 3/6），无 0x50/0x1A/0x7E、无死循环 |
| 映射期间把 `readyEvent` 超时调小（模拟 stager 未完成） | 不回滚执行中的 stager；无崩溃 |
| 开启 Driver Verifier（provider + victim）重复映射 | 无 Verifier 违规 |
| 开启 HVCI 的 Win11 26100 | 要么显式拒绝，要么成功且无完整性告警 |
| 进程在映射中途被 `TerminateProcess` | 无残留服务键、无残留 `System32\drivers` 文件、无残留 `%TEMP%` 文件 |
| 宿主机已运行同一 provider 驱动 | KDU 退出后该驱动仍加载、服务键仍在（P1-6 回归） |
| 宿主机已安装 Process Explorer 服务 | KDU 不得删除 `PROCEXP152.sys`/其服务键（P1-6 回归） |

### 9.2 取证可见性检查（每轮记录）

- 用户态：Sysmon 1/6/7/11/13；`Microsoft-Windows-CodeIntegrity/Operational` 3033/3077；Defender Operational；`fsutil usn readjournal C:`；`$MFT` 用原始解析确认文件记录与时间戳；`driverquery /v`；`Get-ChildItem $env:TEMP`。
- 内核态：`lm`（确认映射驱动不在模块表）、`!for_each_module`、`!poolused`（确认无泄漏增长）、`dt nt!_DRIVER_OBJECT` 遍历 `\Driver` 目录（确认无 `Wf*`/`Ws*`）、`!chkimg`、`!analyze -v`。
- 注册表：导出 `HKLM\SYSTEM\CurrentControlSet\Services` 前后差分；删除后用离线工具检查 hive slack（确认值内容已被覆盖）。

### 9.3 回归口径

- 每次改动只跑“默认 provider + 默认 V1 + 一个 PreferPhysical 与一个 DirectVM provider”三条最小路径，再跑全 provider 冒烟。
- 所有 P0/P1 修复必须附带一条“触发条件复现脚本/步骤”，避免回归。

---

## 10. 不建议做（与硬性要求冲突）

1. **不要清理 `MmUnloadedDrivers` / `PiDDBCacheTable` / `PsLoadedModuleList`**：涉及 PatchGuard 与未文档化结构，跨 build 差异大，直接违背“不引入蓝屏、跨机器通用”。若产品必须，只能作为“可选、带 build 白名单、VM 验证”的独立模块，且默认关闭。
2. **不要在 DSE 路径上使用“物理暴力扫描”作为默认**：耗时不可控、会命中无关页，收益（关 DSE）在 Win11 + HVCI/黑名单环境下也越来越低。
3. **不要为了“更隐蔽”而给 victim 起与内部标识矛盾的假名**（P1-7）：这类伪装在交叉校验下反而提高可疑度，且引入“删除真实系统驱动”的风险。
4. **不要以“删除系统事件日志/清空 USN”作为反取证手段**：这本身是最高等级的入侵指标，且破坏宿主可维护性。

---

## 附录 A：本次审查覆盖的文件

`main.cpp`、`kduprov.cpp/.h`、`drvmap.cpp/.h`、`shellcode.cpp/.h`、`shellmasm.asm`、`dsefix.cpp/.h`、`victim.cpp/.h`、`sup.cpp`（加载/物理内存/PTE/删除/符号协作部分）、`ps.cpp/.h`、`pagewalk.cpp/.h`、`sig.h`、`compress.cpp`、`sym.cpp`、`envdetect.cpp`（只读探测部分）、`kduplist.h`、`idrv/lenovo.cpp`、`idrv/dbk.cpp`（仅接口相关）、`tests/*`。

## 附录 B：建议的最小工单拆分

1. **KDU-SEC-01** shellcode 边界校验（P0-1）—— 1 人，独立分支，先于一切。
2. **KDU-SEC-02** 物理写原语归档/校验/回滚 + DSE2 判据（P0-2、P2-10）。
3. **KDU-SEC-03** 超时竞态（P0-3）与 Debug 阻断（P0-4）。
4. **KDU-SEC-04** 加载/卸载事务化清理 + 误卸载修复（P1-5、P1-6、P2-1、P2-13）。
5. **KDU-SEC-05** 映射后回滚与 V3 对象治理（P1-2、P1-8、P2-5、P2-6）。
6. **KDU-SEC-06** 用户态痕迹收敛（P1-9、P1-10、P2-8）。
7. **KDU-SEC-07** DSE 4 字节写与模板统一（P1-1、P3-7）。
8. **KDU-SEC-08** 输入校验与 ps/pagewalk 版本健壮性（P1-4、P2-2、P2-3、P2-4）。

---

## 11. 修复记录（2026-12-14 第一轮）

本轮只改内核侧文件及其直接依赖的头文件/汇编，用户态加载路径（`kduprov.cpp`、`victim.cpp`、`main.cpp`、`sup.cpp`、`ps.cpp`、`idrv/*`、`tests/*`）未改动。

### 11.1 改动文件

| 文件 | 改动摘要 |
|---|---|
| `shellcode.cpp` | P0-1 四个 stager 内联边界校验；P0-3 StageState 三态；P1-8 去 `OBJ_PERMANENT`；P1-11 `RtlLookupFunctionEntry`；P2-6 失败路径回收镜像；P2-7 用户态缓冲改 RW |
| `shellcode.h` | `PAYLOAD_HEADER_V1/V2/V3` 增加版本无关偏移的 `StageState`；定义 `KDU_STAGE_INIT/RUNNING/DONE` |
| `drvmap.cpp` | P0-2 物理写归档/校验/回滚；P0-3 超时按 StageState 决策；P0-4 Debug 阻断；P1-2 成功后回滚；P1-10 无名 section + 提前卸载 ntoskrnl；P3-2 跨页 jmp 保护；P3-4 改用 `DispatchRva` |
| `drvmap.h` | `KDUShowPayloadResult` 返回 payload NTSTATUS；新增归档/回滚/StageState 助手声明 |
| `dsefix.cpp` | P1-1 4 字节写；P2-10 初始化 + 写/读回校验 + 回滚；P2-15 `SizeOfImage` 下溢 |
| `kduprov.h` | 新增 `KDU_PATCH_RECORD`、归档字段、`KDU_PATCH_MAX_PAGES`；拆开 `ArbitraryData`/`DispatchRva` 联合体 |
| `shellmasm.asm` | `BaseShellDSEFix`/`ZmShellDSEFix` 的存储指令改为 `mov dword ptr[rax], ecx` |

### 11.2 问题编号对应

- **P0-1**：`SC_VALIDATE_VIEW` / `SC_VALIDATE_PE_HEADERS` / `SC_RELOCATE_IMAGE` 三个宏展开进 V1/V2/V3/V4。校验视图大小、`ImageSize`、DOS/NT 签名、`e_lfanew`、`Magic`、`SizeOfImage == ImageSize`、入口 RVA、重定位目录与每个 `SizeOfBlock`/entry；分配改为 64 位 `(SIZE_T)isz + PAGE_SIZE`。失败置 `STATUS_INVALID_PARAMETER` 并走唯一 `ScBail` 出口，不新增提前 `ret`。`KDUShowPayloadResult` 返回该状态，映射入口据此把 `bSuccess` 置 FALSE。
- **P0-2**：`KDU_PHYSMEM_ENUM_PARAMS` 增加堆归档（最多 8 条、每条整页或定长），`KDUPagePatchCallback` 写前归档、写后读回校验、失败/超页数（>4）即停；新增 `KDURollbackPhysPatches`，brute-force 失败与成功后均回滚；`KDUControlDSE2` 先 `RtlSecureZeroMemory`，判据改为“已改页数>0 且写校验通过 且延时读回 `g_CiOptions==DSEValue`”，最后回滚 victim 页。
- **P0-3**：stager 入口写 `RUNNING`、统一出口写 `DONE`；用户态新增 `KDUReadPayloadStageState`。超时仅在 `StageState==INIT` 或设备打开失败时回滚；`RUNNING`/设备已打开则保持补丁并报告。
- **P0-4**：`KDUMapDriver` 在 `_DEBUG` 下直接拒绝；`ScAllocate` 超限在所有配置下失败，避免固定缓冲溢出。`KDUControlDSE2` 原有 Debug 阻断保留。
- **P1-1**：汇编改为 4 字节存储，`dsefix.cpp` 同步改为 `*(PULONG)&shellBuffer[0xC]`，最小尺寸断言 16。`DbkControlDSE` 的 8 字节写落在 `mov rcx,imm64` 的 8 字节立即数区间内，仍兼容。
- **P1-2**：DirectVM / PhysicalTranslate / brute-force 在事件触发且 `StageState==DONE` 后 `Sleep(250)` 再恢复原始字节（先 entry jmp，后 stager 区）。
- **P1-8**：V3 去掉 `OBJ_PERMANENT`，成功后 `ObMakeTemporaryObject`（保留一次引用以维持驱动加载）。注册表真实键与 `objectSize` 未改，见 11.4。
- **P1-10**：section 改为无名（`NtCreateSection` 传 `NULL` 对象属性），删除 SD/UUID；`KDUSetupShellCode` 在导入解析完成后立即 `LdrUnloadDll(ntoskrnl)` 并清空 `NtOsMappedBase`。用户态缓冲改 `PAGE_READWRITE`（仅 Debug 自测用 RWX）。
- **P1-11**：`ScSizeOfProc` 优先 `RtlLookupFunctionEntry`，并要求范围以 `0xC3` 结束，否则回退原扫描 + 最小尺寸 sanity。
- **P2-6**（部分）：V1/V2/V3/V4 在“线程未创建 / work item 未入队 / 驱动对象未建立或 DriverEntry 失败 / 引用失败”时回收映射镜像。`FUNC_TABLE` 新增 `ExFreePoolWithTag`。
- **P2-7**：用户态 shellcode 缓冲 Release 下为 RW。
- **P2-10 / P2-15**：见 P0-2 与 11.2 dsefix 条目；`KDUQueryCiEnabled` 的 `SizeOfImage` 下溢与扫描边界已修。
- **P3-2**：cross-page 回调与 translate/DirectVM 路径在 `DispatchPageOffset + 5 > PAGE_SIZE` 时跳过/中止。
- **P3-4**：`KDU_CONTEXT` 拆开联合体，drvmap 只读 `DispatchRva`，避免被 `ArbitraryData` 别名污染。

### 11.3 必须在 VM 中验证的改动

1. **P0-1**：用截断 PE、`e_lfanew` 越界、`SizeOfBlock=0`、超大 `SizeOfImage` 四类畸形输入，确认进程返回失败且不蓝屏；确认宏展开后 V1 stager 的 `ScSizeOfProc` 尺寸仍 `< BOOTSTRAPCODE_SIZE_V1`（建议在 Release 下打印 `procSize`）。
2. **P0-1/P1-11**：确认 Release 下四个 stager 各只有一条 `ret`、`.pdata` 范围以 `ret` 结束、无热/冷分裂（反汇编核对 `ScDispatchRoutineV1/V2/V3`、`ScLoaderRoutineV1`）。
3. **P0-2**：用 `PhysMemoryBruteForce` provider 制造写失败/校验失败/多页命中，确认归档回滚后 victim 页字节与写前一致；DSE2 在读回不匹配时返回失败。
4. **P0-3/P1-2**：人为拉长 stager（慢盘/低内存）制造超时，确认不出现 0x50/0x1A/0x7E；正常路径确认 250ms 后 victim 恢复且映射驱动仍在运行。
5. **P0-4**：Debug 构建映射必须被拒绝且不加载 provider。
6. **P1-1**：DSE provider（base 与 zemana）改 `g_CiOptions` 后只写 4 字节；验证 `g_CiOptions+4` 未被清零；确认 `mov rcx,imm64` 的 8 字节写入路径（dbk）仍可执行。
7. **P1-8**：V3 映射后 `\Driver` 对象可被清理（引用释放后消失），且 DriverEntry 仍能正常返回。
8. **P1-10**：映射后 `lm`/`!for_each_module` 中不再出现 `ntoskrnl.exe`；进程模块枚举无异常。
9. **P2-6/P2-7**：`!poolused` 在失败路径不再增长；用户态缓冲权限为 RW。
10. **P2-10/P2-15**：DSE2 在 `ReadKernelVM` 缺失/读回失败时的行为；极小 `SizeOfImage` 输入不再下溢。

### 11.4 未修 / 客户端侧缺口（需客户端工程师处理）

1. **P0-4 完整闭环**：`kduprov.cpp` 的 `KDUProviderVerifyActionType` 在 `_DEBUG` 下仍 `return TRUE`，需同步加阻断（本 Agent 未改该文件）。
2. **P1-4**：`main.cpp` `HwlMapImage` 的输入 PE 校验强度需客户端确认（本轮仅在 `KDUStorePayloadInSection` 增加 `RtlImageNtHeader == NULL` 保护）。
3. **P1-5/P1-6/P1-7/P2-1/P2-8/P2-9/P2-13/P3-9/P3-10**：`kduprov.cpp`、`victim.cpp`、`sup.cpp` 的驱动落盘、服务键、误卸载、TOCTOU、删除语义等，均未改。
4. **P1-9**：`main.cpp` 的 `SeLoadDriver/SeDebug` 未关闭。
5. **P1-12**：`sym.cpp` 符号下载与 DLL 搜索路径未改。
6. **P2-5**：映射镜像保留完整 PE 头、池标签当密钥，未改（避免破坏现有映射语义）。
7. **P2-6 剩余**：V2 的 `WorkItem` 在成功入队后仍由 stager 泄漏（无安全释放时机，需驱动侧配合）；`DriverName`/`ServiceKeyName` 的属主释放未动，避免双释放。
8. **P1-8 剩余**：V3 仍使用硬编码 `objectSize` 与会话/注册表路径；未改为真实良性服务键（避免破坏驱动自读配置）。
9. **P1-10 剩余**：仍未改为“私有映射 ntoskrnl”，当前只是导入解析后立即卸载。
10. **P0-2 说明**：报告原建议“payload 放页尾”不可行——进入 cross-page 分支时 dispatch 偏移必然 > 半页，页尾 2KB 与 dispatch 重叠；本轮保留页首放置，改用整段归档 + 读回校验 + 回滚解决数据丢失问题。
11. **P2-11/P2-12/P2-14/P3-1/P3-3/P3-5/P3-6/P3-7/P3-8**：`ps.cpp`/`sup.cpp`/`tests`/`idrv` 侧，未改。

