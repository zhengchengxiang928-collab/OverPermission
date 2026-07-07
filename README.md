# 自动化越权渗透测试工具

这是一个本地 Streamlit Web UI 工具，用于在授权范围内进行水平越权和垂直越权验证。

## 安全边界

- 仅用于已授权目标。
- 优先通过 HAR、JSON、CSV 或手动录入方式导入请求数据。
- 可选进行同源、低速、只读发现。
- 默认跳过 `POST`、`PUT`、`PATCH`、`DELETE` 请求。
- 默认脱敏 `Cookie`、`Authorization`、`Set-Cookie` 等敏感头。

## 运行方式

推荐直接运行启动脚本：

```powershell
.\start.bat
```

脚本会自动创建 `.venv`、安装依赖并启动 Web 页面。

如需手动启动，可使用：

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
streamlit run app.py
```

## 测试

```powershell
pytest
```

## 第一版使用流程

1. 输入授权测试目标的登录页或 Base URL。
2. 选择水平越权、垂直越权或同时测试。
3. 按界面提示填入测试账号的 Cookie/Header。
4. 导入 HAR、JSON、CSV，或手工输入接口清单。
5. 如需自动发现，启用同域低速只读发现并点击“运行同域发现”。
6. 点击“开始测试”并查看进度、预计剩余时间和接口结果。
7. 选择结果行或下拉项查看接口详情。
8. 导出 Excel、Word 或 PDF 报告。
