//! Example question-to-SQL pairs sent with every prompt (few-shot).
//! Keep them short, correct and in both languages.

pub struct Example {
    pub question: &'static str,
    pub sql: &'static str,
}

pub static EXAMPLES: &[Example] = &[
    Example {
        question: "Which IAM users created access keys this week?",
        sql: "SELECT actor_user_name, count(*) AS keys_created\nFROM events\nWHERE source_type = 'aws:cloudtrail' AND api_operation = 'CreateAccessKey'\n  AND time > now() - INTERVAL '7 days'\nGROUP BY actor_user_name\nORDER BY keys_created DESC",
    },
    Example {
        question: "过去 24 小时 WAF 拦截最多的前 10 个来源 IP",
        sql: "SELECT src_endpoint_ip, count(*) AS blocked\nFROM events\nWHERE class_uid = 4002 AND action = 'Denied'\n  AND time > now() - INTERVAL '24 hours'\nGROUP BY src_endpoint_ip\nORDER BY blocked DESC\nLIMIT 10",
    },
    Example {
        question: "Failed SSH or console logins in the last hour, by user",
        sql: "SELECT actor_user_name, src_endpoint_ip, count(*) AS failures\nFROM events\nWHERE class_uid = 3002 AND status = 'Failure'\n  AND time > now() - INTERVAL '1 hour'\nGROUP BY actor_user_name, src_endpoint_ip\nORDER BY failures DESC",
    },
    Example {
        question: "显示最近一天包含 \"segfault\" 的日志",
        sql: "SELECT time, device_hostname, message\nFROM events\nWHERE message ILIKE '%segfault%'\n  AND time > now() - INTERVAL '1 day'\nORDER BY time DESC\nLIMIT 100",
    },
];
