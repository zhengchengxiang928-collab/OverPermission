# 自动化越权渗透测试工具

这是一个本地 Streamlit Web UI 工具，用于在授权范围内进行水平越权和垂直越权验证。

## 安全边界

- 仅用于已授权目标。
- 优先通过 HAR、JSON、CSV 或手动录入方式导入请求数据。
- 可选进行同源、低速、只读发现。
- 默认跳过 `POST`、`PUT`、`PATCH`、`DELETE` 请求。
- 默认脱敏 `Cookie`、`Authorization`、`Set-Cookie` 等敏感头。

## 运行方式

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
