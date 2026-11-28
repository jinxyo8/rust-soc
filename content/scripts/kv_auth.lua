-- Example Lua parser: "key=value" authentication lines.
-- 示例 Lua 解析器："key=value" 格式的认证日志行。
--
--   2026-11-28T10:00:00Z action=login result=fail user=root src=203.0.113.7
--
-- parse(record, data): record is the raw line; data is the decoded JSON
-- object when the line is JSON, else nil. Return a table of fields named
-- like the events table's columns, a list of tables, or nil to drop it.
-- parse(record, data)：record 是原始行；如果该行是 JSON 对象，data 为解码后的
-- 表，否则为 nil。返回以事件表列名为键的表、表的列表，或返回 nil 丢弃该行。

function parse(record, data)
  -- Split on whitespace first: one pattern over the whole line would be
  -- slow on a long run of letters with no "=".
  -- 先按空白拆分：对整行直接匹配，遇到很长且没有 "=" 的字母串时会很慢。
  local fields = {}
  for tok in string.gmatch(record, "%S+") do
    local k, v = string.match(tok, "^(%w+)=(.+)$")
    if k then
      fields[k] = v
    end
  end
  if fields.action ~= "login" then
    return nil
  end
  local failed = fields.result == "fail"
  return {
    time = string.match(record, "^(%S+Z)"),
    class_uid = 3002,          -- Authentication
    activity_id = 1,           -- Logon
    status = failed and "Failure" or "Success",
    severity_id = failed and 3 or 1,
    actor_user_name = fields.user,
    src_endpoint_ip = fields.src,
  }
end
