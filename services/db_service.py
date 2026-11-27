"""SQL Server 数据库服务：连接串构建、表结构查询（含磁盘缓存）、只读 SELECT 执行

数据库操作逻辑移植自 Ly.Tools（app/db_schema.py、app/agent.py）。
"""
import hashlib
import json
import re
import time

import pyodbc

# ---------- Schema 磁盘缓存 ----------
# 远程库元数据查询需建连+多轮元数据 SQL（0.3~1s+），且表结构极少变化：
# 结果落盘缓存（TTL 内直接读文件），force_refresh=True 或缓存缺失/过期时直连重查并回写。
_SCHEMA_CACHE_DIR = "cache/schema"
_SCHEMA_CACHE_TTL = 24 * 3600  # 缓存有效期（秒）

# SELECT 查询连接按连接串缓存复用（省每次 50~300ms 的 TCP+TLS 握手）
_SQL_CONN = {}

# 单次查询默认行数上限（SQL 未写 TOP 时自动补）
DEFAULT_TOP_ROWS = 10

# 写操作关键字黑名单（词边界匹配，命中任意一个即拦截）：数据修改 + 表结构修改 + 其他危险操作
_DANGEROUS_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|DROP|ALTER|CREATE|EXEC|EXECUTE|"
    r"GRANT|REVOKE|DENY|BACKUP|RESTORE|BULK\s+INSERT|OPENROWSET|OPENQUERY)\b",
    re.IGNORECASE,
)


def _build_conn_str(cfg):
    """构建 ODBC 连接串，cfg 为环境配置（server/port/database/uid/pwd）"""
    port = cfg.get("port") or 1433
    drivers = [d for d in pyodbc.drivers() if "ODBC Driver 17" in d or "ODBC Driver 18" in d]
    if not drivers:
        drivers = [d for d in pyodbc.drivers() if "SQL Server" in d]
    driver = drivers[0] if drivers else "ODBC Driver 17 for SQL Server"
    # Driver 17 默认不加密，不要传 Encrypt；
    # Driver 18 默认 Encrypt=yes，必须显式 TrustServerCertificate=yes 才能连未签证书的服务器
    if "Driver 18" in driver:
        return (
            f"DRIVER={{{driver}}};"
            f"SERVER={cfg['server']},{port};"
            f"DATABASE={cfg['database']};"
            f"UID={cfg['uid']};"
            f"PWD={cfg['pwd']};"
            f"Encrypt=yes;"
            f"TrustServerCertificate=yes;"
            f"Connection Timeout=8;"
        )
    return (
        f"DRIVER={{{driver}}};"
        f"SERVER={cfg['server']},{port};"
        f"DATABASE={cfg['database']};"
        f"UID={cfg['uid']};"
        f"PWD={cfg['pwd']};"
        f"Connection Timeout=8;"
    )


def _schema_cache_path(cfg):
    key = hashlib.md5(f"{cfg['server']}|{cfg['database']}".encode("utf-8")).hexdigest()
    return f"{_SCHEMA_CACHE_DIR}/{key}.json"


def get_schema_tree(cfg, force_refresh=False):
    """返回树形结构：数据库 -> 表(备注) -> 字段(类型, 备注) + 索引"""
    # 缓存规则：结果按 server|database 的 MD5 落盘，24h 内直接读文件返回（不连远程库）；
    # 缓存缺失/过期或 force_refresh=True 时直连查询并回写缓存（写失败不影响结果返回）。
    import os
    cache_path = _schema_cache_path(cfg)
    if not force_refresh:
        try:
            age = time.time() - os.path.getmtime(cache_path)
            if age < _SCHEMA_CACHE_TTL:
                with open(cache_path, "r", encoding="utf-8") as f:
                    return json.load(f)
        except FileNotFoundError:
            pass
        except Exception:
            pass  # 缓存读取失败，回退直连查询

    conn_str = _build_conn_str(cfg)
    try:
        conn = pyodbc.connect(conn_str, timeout=8)
    except pyodbc.Error as e:
        raise ConnectionError(f"连接失败: {e}")

    try:
        cursor = conn.cursor()

        # 数据库备注
        db_remark = ""
        try:
            row = cursor.execute("""
                SELECT CAST(ep.value AS NVARCHAR(MAX)) AS remark
                FROM sys.extended_properties ep
                WHERE ep.major_id = 0 AND ep.name = 'MS_Description'
            """).fetchone()
            if row:
                db_remark = row[0] or ""
        except Exception:
            pass

        # 表列表 + 备注
        cursor.execute("""
            SELECT
                t.object_id,
                t.name AS table_name,
                CAST(ep.value AS NVARCHAR(MAX)) AS remark
            FROM sys.tables t
            LEFT JOIN sys.extended_properties ep
                ON ep.major_id = t.object_id AND ep.minor_id = 0
                AND ep.name = 'MS_Description'
            ORDER BY t.name
        """)
        tables = cursor.fetchall()

        # 批量查询：全部字段（一次取全库，避免每表一次网络往返）
        all_cols_sql = """
            SELECT
                c.object_id,
                c.name AS column_name,
                ty.name AS data_type,
                c.max_length, c.precision, c.scale,
                c.is_nullable,
                CAST(ep.value AS NVARCHAR(MAX)) AS remark
            FROM sys.columns c
            JOIN sys.types ty ON c.user_type_id = ty.user_type_id
            LEFT JOIN sys.extended_properties ep
                ON ep.major_id = c.object_id AND ep.minor_id = c.column_id
                AND ep.name = 'MS_Description'
            ORDER BY c.object_id, c.column_id
        """

        # 批量查询：全部索引（含主键），columns 为按键序逗号连接的列名串
        all_idx_sql = """
            SELECT
                i.object_id,
                i.name AS index_name,
                i.is_unique,
                i.is_primary_key,
                i.type_desc,
                STUFF((
                    SELECT ',' + c.name
                    FROM sys.index_columns ic
                    JOIN sys.columns c
                        ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                    WHERE ic.object_id = i.object_id
                        AND ic.index_id = i.index_id
                        AND ic.is_included_column = 0
                    ORDER BY ic.key_ordinal
                    FOR XML PATH('')
                ), 1, 1, '') AS key_cols
            FROM sys.indexes i
            WHERE i.name IS NOT NULL
            ORDER BY i.object_id, i.name
        """

        cols_by_table = {}
        try:
            cursor.execute(all_cols_sql)
            for c in cursor.fetchall():
                type_str = _format_type(c.data_type, c.max_length, c.precision, c.scale)
                cols_by_table.setdefault(c.object_id, []).append({
                    "name": c.column_name,
                    "type": type_str,
                    "remark": c.remark or "",
                    "nullable": bool(c.is_nullable),
                })
        except Exception:
            pass

        idx_by_table = {}
        try:
            cursor.execute(all_idx_sql)
            for i in cursor.fetchall():
                idx_by_table.setdefault(i.object_id, []).append({
                    "name": i.index_name,
                    "columns": i.key_cols or "",
                    "is_unique": bool(i.is_unique),
                    "is_primary": bool(i.is_primary_key),
                    "type": i.type_desc or "NONCLUSTERED",
                })
        except Exception:
            pass

        tree_tables = []
        for t in tables:
            tree_tables.append({
                "name": t.table_name,
                "remark": t.remark or "",
                "columns": cols_by_table.get(t.object_id, []),
                "indexes": idx_by_table.get(t.object_id, []),
            })

        tree = {
            "database": cfg["database"],
            "remark": db_remark,
            "tables": tree_tables,
        }
        try:
            os.makedirs(_SCHEMA_CACHE_DIR, exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(tree, f, ensure_ascii=False)
        except Exception:
            pass  # 缓存写入失败不影响本次结果返回
        return tree
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _format_type(dt, max_length, precision, scale):
    """把类型元数据格式化为可读类型串（如 nvarchar(50)、decimal(18,2)）"""
    if dt in ("varchar", "char", "varbinary", "binary"):
        return f"{dt}({max_length if max_length > 0 else 'max'})"
    if dt in ("nvarchar", "nchar"):
        return f"{dt}({max_length // 2 if max_length > 0 else 'max'})"
    if dt in ("decimal", "numeric"):
        return f"{dt}({precision},{scale})"
    return dt


def _clean_for_check(s):
    """剥离字符串常量和注释，返回仅用于关键字扫描的文本（避免正文误伤、注释夹带漏拦）"""
    # 先剥字符串字面量（'' 转义成对匹配），再剥 -- 行注释与块注释；
    # 剥离后剩余文本若仍含黑名单关键字，说明关键字出现在真实 SQL 结构中，须拦截。
    s = re.sub(r"'(?:[^']|'')*'", "''", s)
    s = re.sub(r"--[^\n]*", " ", s)
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.DOTALL)
    return s


def sanitize_sql(raw_sql):
    """清洗 SQL 文本并做只读校验，返回可直接执行的 SELECT 语句"""
    # 规则：去除 markdown 代码块；禁止一条请求多条语句；只允许 SELECT/WITH 开头的
    # 只读语句；语句结构中（字符串常量与注释已剥离）命中写操作/表结构修改关键字
    # 一律拦截；通过校验后若未写 TOP 则自动补 TOP N。
    if not raw_sql:
        raise ValueError("SQL 不能为空")

    s = raw_sql.strip()
    # 去除 ```sql ... ``` 或 ``` ... ```
    fence = re.match(r"^```(?:sql)?\s*(.+?)\s*```$", s, re.DOTALL | re.IGNORECASE)
    if fence:
        s = fence.group(1).strip()

    # 防止一条请求里多条语句
    if ";" in s.rstrip(";"):
        raise ValueError("禁止执行多条 SQL 语句")

    # 写操作/表结构修改关键字拦截 + 前缀检查统一基于剥离字符串常量与注释后的文本：
    # 既不误伤字面量/注释，也防注释夹带变形绕过
    check_text = _clean_for_check(s)
    m = _DANGEROUS_SQL_RE.search(check_text)
    if m:
        raise ValueError(f"检测到写操作/表结构修改关键字 {m.group(1).upper()}，仅允许 SELECT 查询")

    # 只允许 SELECT / WITH（CTE 只读形式）开头（大小写不敏感）
    if not re.match(r"^\s*(SELECT|WITH)\b", check_text, re.IGNORECASE):
        raise ValueError("仅允许 SELECT 查询语句")

    # WITH 开头的 CTE 语句不补 TOP（CTE 结构无法简单注入）；未写 TOP 的 SELECT 补 TOP N
    if re.match(r"^\s*WITH\b", s, re.IGNORECASE):
        return s
    if not re.match(r"^\s*SELECT\s+TOP\b", s, re.IGNORECASE):
        s = re.sub(r"^\s*SELECT\b", f"SELECT TOP {DEFAULT_TOP_ROWS}", s, count=1,
                   flags=re.IGNORECASE)
    return s


def _slim_sql_error(e):
    """SQL Server 报错瘦身：剥掉驱动前缀，只留错误码+消息（截断 400 字符）"""
    msg = str(e).strip()
    m = re.match(r"^\('.*?',\s*'(.*)'\)$", msg, re.S)  # 剥掉 pyodbc 元组字符串包裹 ('42000', '...')
    if m:
        msg = m.group(1)
    segs = re.findall(r"\[SQL Server\](.*?)(?=; \[|$)", msg, re.S)
    out = []
    for s in segs:
        s = re.sub(r"\s*\([0-9]+\)\s*$", "", s.strip()).strip()  # 剥掉末尾错误号 (4104)
        if s and s not in out:
            out.append(s)
    text = "；".join(out) if out else msg
    if len(text) > 400:
        text = text[:400] + "…(已截断)"
    return text


def execute_select_sql(cfg, sql):
    """以只读方式执行 SELECT，返回 (列名列表, 行数据列表)"""
    # 连接按连接串缓存复用；执行前做存活检查（SELECT 1），连接失效时自动重建；
    # 会话级设置 READ UNCOMMITTED 隔离级别，避免只读查询阻塞业务。
    conn_str = _build_conn_str(cfg)
    conn = _SQL_CONN.get(conn_str)
    if conn is not None:
        try:
            conn.cursor().execute("SELECT 1").fetchone()  # 存活检查
        except Exception:
            conn = None
            _SQL_CONN.pop(conn_str, None)
    if conn is None:
        try:
            conn = pyodbc.connect(conn_str, timeout=8, readonly=True)
        except pyodbc.Error as e:
            raise ConnectionError(f"执行 SQL 连接失败: {e}")
        _SQL_CONN[conn_str] = conn

    try:
        cursor = conn.cursor()
        cursor.execute("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
        cursor.execute(sql)
        columns = [c[0] for c in cursor.description] if cursor.description else []
        rows = []
        for r in cursor.fetchall():
            row = []
            for v in r:
                try:
                    if v is None or isinstance(v, (str, int, float, bool)):
                        row.append(v)
                    else:
                        row.append(str(v))
                except Exception:
                    row.append(str(v))
            rows.append(row)
        return columns, rows
    except pyodbc.Error as e:
        # 连接级错误（链路断开等）时丢弃缓存连接，下次重建；语法错误等连接仍可用
        try:
            if conn and any(x in str(e) for x in ("08S01", "08001", "08003", "通信", "链接", "链路")):
                _SQL_CONN.pop(conn_str, None)
                conn.close()
        except Exception:
            pass
        raise RuntimeError(f"SQL 执行失败: {_slim_sql_error(e)}")
    finally:
        try:
            conn.cursor().close()
        except Exception:
            pass
