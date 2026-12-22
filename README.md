# MuMuVMI

基于宿主机 **VMI（Virtual Machine Introspection，虚拟机自省）** 的 MuMu 模拟器外置只读内存访问工具与 Cheat Engine Server（CEServer）。

无需 Root 权限，无需在 Android 模拟器内部安装、推送或注入任何组件，仅使用 Python 标准库直接从 Windows 宿主机外部解析虚拟机内存与系统结构，既可作为独立的 Python VMI 读取库使用，也可为兼容 CEServer 协议的客户端提供只读访问能力。

---

## 什么是 VMI（Virtual Machine Introspection）？

**VMI（虚拟机自省 / 虚拟机内省）** 是虚拟化与系统安全研究中的标准技术概念，核心思想是：**站在虚拟机外部（宿主机层），直接观察、解析并还原虚拟机内部的运行状态（进程列表、内存映射、模块信息等），而无需在虚拟机内部部署任何代理程序（Agentless）。**

### 传统方案 vs 宿主机 VMI 方案

| 对比维度 | 传统 In-Guest 方案（模拟器内运行 `ceserver`） | MuMuVMI（宿主机侧 VMI） |
| :--- | :--- | :--- |
| **Root 权限** | 通常需要 Root 权限 | **无需 Root** |
| **Guest 端改动** | 需向 Android 内推送并运行可执行文件或注入模块 | **零侵入（Agentless）**，模拟器内无额外进程/文件 |
| **工作视角** | 从 Android 系统内部调用 `ptrace` / `/proc` | 从 Windows 宿主机直接读取 `MuMuVMMHeadless.exe` 内存 |
| **访问权限** | 读写混合，易触发内部环境限制 | **纯宿主机只读**，不修改虚拟机内存 |

### 地址翻译链路

MuMu 模拟器底层运行着基于 VirtualBox 架构的 Linux/Android 虚拟机（宿主机进程为 `MuMuVMMHeadless.exe`）。`MuMuVMI` 在 Windows 侧直接打通了从 Android 进程虚拟地址到宿主机内存的完整映射链路：

```text
Guest 虚拟地址 (GVA)
  └─▶ x86_64 四级页表遍历 (目标进程页表基址)
        └─▶ Guest 物理地址 (GPA)
              └─▶ VirtualBox PGMRAMRANGE / PGMCHUNKR3MAP 实时映射
                    └─▶ 宿主机进程虚拟地址 (HVA @ MuMuVMMHeadless.exe)
```

借助这条链路，程序在宿主机外部即可直接还原出 Android 内部的进程信息、模块列表与内存区域布局，并通过 CEServer 协议提供给外部客户端使用。

---

## 核心特性

- **零第三方依赖、开箱即用**：全部脚本仅依赖 Windows 64 位 Python 3.13+ 标准库，下载仓库后无需修改路径或安装额外依赖即可直接运行。
- **宿主机纯只读访问**：宿主机侧仅申请只读进程权限（`PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`），不修改目标进程与虚拟机内存。
- **兼容 CEServer 网络协议**：可对接标准版或自编译去特征版 Cheat Engine 客户端，支持枚举 Android 内部进程（含完整应用包名）、模块与内存区域及只读扫描。
- **大内存扫描优化**：采用区间级批量四级页表遍历、多级页表缓存、稀疏内存空洞跳过及内存块动态同步机制，提升大范围读取与扫描效率。
- **提供完整底层研究工具链**：附带 HVA 布局枚举、VirtualBox PGM 结构探测与解码、页表闭环验证以及 Linux 内核结构偏移自动标定工具，方便向不同内核版本扩展适配。

---

## 目录结构

```text
MuMuVMI/
├── README.md                              # 项目说明文档
├── LICENSE                                # GNU GPL-3.0 开源协议
├── .gitignore                             # Git 忽略规则
├── mumu_ceserver.py                       # 宿主机只读 CEServer 主服务（内嵌默认偏移，单文件开箱即用）
├── mumu_vmi_reader.py                     # 独立 Python VMI 读取库与命令行进程/VMA 查询工具
├── offsets/
│   └── kernel_offsets_5_4_32.json         # 已验证的 Linux 5.4.32 内核结构体偏移配置
├── tools/                                 # 内核偏移标定与 VirtualBox 底层结构探索工具
│   ├── calibrate_kernel_offsets.py        # 自动标定内核偏移、导出 JSON 并还原 Guest 进程列表
│   ├── inspect_hva_layout.py              # 枚举 MuMuVMMHeadless.exe 的 HVA 内存区域与候选块
│   ├── probe_vbox_chunk_table.py          # 扫描定位 2MB Chunk 指针表候选结构
│   ├── probe_vbox_pgm.py                  # 探测 Linux Banner / VMCOREINFO 及 PGMRAMRANGE 候选区域
│   ├── decode_vbox_pgm.py                 # 解析完整 VMCOREINFO、PGMCHUNKR3MAP 与 PGMRAMRANGE 链表
│   ├── decode_pgmpage.py                  # 解析 16 字节 PGMPAGE 编码与 Base RAM 节点
│   └── verify_gva_translation.py          # 验证 GVA -> GPA -> HVA 四级页表翻译闭环
└── tests/                                 # CEServer 协议回归测试（纯 Mock，无需启动模拟器）
    ├── test_ceserver_protocol.py          # CE 7.5 协议基础命令与对齐测试
    └── test_ceserver_framing.py           # 连接初始化时序、分包帧边界、超时与只读拒绝测试
```

---

## 适用环境与前置条件

- **宿主机**：Windows 64 位系统。
- **Python**：64 位 Python 3.13+（仅使用标准库，无需 `pip install`）。
- **模拟器**：MuMuPlayer（已在 Android 12 / Linux `5.4.32-perf-gda349bfae95e` x86_64 环境下验证，对应宿主机进程 `MuMuVMMHeadless.exe`）。
- **客户端**：支持 CEServer 网络协议的 Cheat Engine 客户端（本机验证使用自编译去特征版 CE，亦兼容常规支持 CEServer 协议的 CE 客户端）。
- **运行权限**：如遇进程读取权限不足，请以**管理员身份**运行终端。

---

## 快速开始

### 1. 启动只读 CEServer

先启动 MuMuPlayer 模拟器，再在仓库根目录运行：

```powershell
python mumu_ceserver.py
```

- 程序会自动查找运行中的 `MuMuVMMHeadless.exe`，默认监听 `127.0.0.1:52736`。
- 运行期间无需额外操作；在控制台输入 `r` 回车可手动刷新物理块映射，输入 `q` 回车可安全退出。
- 在 Cheat Engine 中点击 **Select a process to open -> Network**，填入主机 `127.0.0.1`、端口 `52736` 并连接，即可直接查看并只读扫描 Android 内部进程。

### 2. 使用独立 Python VMI 读取工具

所有路径均按仓库相对位置自动解析，下载后可直接运行：

```powershell
# 列出模拟器内全部用户态 Android 进程
python mumu_vmi_reader.py --list

# 按包名或进程名子串查询目标进程并统计最大的 .so 模块
python mumu_vmi_reader.py com.android.systemui

# 若存在多个模拟器实例或使用自定义偏移文件，可显式指定参数
python mumu_vmi_reader.py com.android.systemui --pid <PID> --offsets offsets/kernel_offsets_5_4_32.json
```

也可以在自己的 Python 脚本中直接导入 `MuMuVMIReader`：

```python
from mumu_vmi_reader import MuMuVMIReader

with MuMuVMIReader() as vmi:
    procs = vmi.list_processes()
    proc = vmi.find_process("com.android.systemui")
    if proc:
        maps = vmi.get_maps(proc)
        data = vmi.read_gva(proc["cr3"], maps[0][0], 64)
```

### 3. 使用底层探索与内核适配工具（`tools/`）

`tools/` 下所有脚本均支持省略 PID 自动查找当前唯一的 `MuMuVMMHeadless.exe` 实例，也可按需在命令行传入 PID：

```powershell
# 自动标定内核偏移并写入 offsets/kernel_offsets_5_4_32.json（同时还原进程列表与 init VMA）
python tools/calibrate_kernel_offsets.py

# 枚举宿主机 HVA 内存布局，默认导出至 output/hva_layout/
python tools/inspect_hva_layout.py

# 探测与解析 VirtualBox PGM 结构及验证四级页表翻译闭环
python tools/probe_vbox_chunk_table.py
python tools/probe_vbox_pgm.py
python tools/decode_vbox_pgm.py
python tools/decode_pgmpage.py
python tools/verify_gva_translation.py
```

### 4. 运行协议单元测试

测试完全使用 Mock 数据，无需启动模拟器或管理员权限：

```powershell
python -B -m unittest discover -s tests -v
```

---

## 当前限制

- **仅支持只读访问**：不包含内存写入与调试器附加功能。
- **内核版本适配范围**：当前已在 Linux `5.4.32-perf-gda349bfae95e`（Android 12）环境下验证，不同内核版本的 MuMuPlayer 可先运行 `tools/calibrate_kernel_offsets.py` 尝试重新标定偏移。
- **单实例默认行为**：`mumu_ceserver.py` 默认面向单个运行中的 `MuMuVMMHeadless.exe` 实例；`mumu_vmi_reader.py` 与 `tools/` 脚本支持通过参数指定目标 PID。

---

## 开源协议

本项目基于 **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)** 协议开源。任何基于本项目的修改或衍生作品在对外发布时，均须遵循相同协议开放源代码。

---

## 免责声明

本项目仅用于 **虚拟化技术研究、VMI（虚拟机自省）原理学习、内存取证分析与合规软件调试**。请勿将本项目用于任何违反当地法律法规、侵犯他人合法权益或破坏软件/服务公平性的用途。使用本项目所产生的一切后果均由使用者自行承担。
