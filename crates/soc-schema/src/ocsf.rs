//! OCSF ids used by the platform (OCSF 1.x).

/// OCSF class ids.
pub mod class {
    pub const BASE_EVENT: u32 = 0;
    pub const PROCESS_ACTIVITY: u32 = 1007;
    pub const AUTHENTICATION: u32 = 3002;
    pub const ACCOUNT_CHANGE: u32 = 3001;
    pub const NETWORK_ACTIVITY: u32 = 4001;
    pub const HTTP_ACTIVITY: u32 = 4002;
    pub const DNS_ACTIVITY: u32 = 4003;
    pub const API_ACTIVITY: u32 = 6003;
    pub const DATASTORE_ACTIVITY: u32 = 6005;
    /// A finding from another detection product (a Wazuh alert).
    pub const DETECTION_FINDING: u32 = 2004;
}

/// Common activity ids.
pub mod activity {
    pub const UNKNOWN: i32 = 0;
    // API Activity
    pub const CREATE: i32 = 1;
    pub const READ: i32 = 2;
    pub const UPDATE: i32 = 3;
    pub const DELETE: i32 = 4;
    // Authentication
    pub const LOGON: i32 = 1;
    pub const LOGOFF: i32 = 2;
    // HTTP Activity: OCSF maps HTTP methods to activity ids.
    pub const HTTP_CONNECT: i32 = 1;
    pub const HTTP_DELETE: i32 = 2;
    pub const HTTP_GET: i32 = 3;
    pub const HTTP_HEAD: i32 = 4;
    pub const HTTP_OPTIONS: i32 = 5;
    pub const HTTP_POST: i32 = 6;
    pub const HTTP_PUT: i32 = 7;
    pub const HTTP_TRACE: i32 = 8;
    // Network Activity
    pub const NETWORK_REFUSE: i32 = 5;
    pub const NETWORK_TRAFFIC: i32 = 6;
    // DNS Activity
    pub const DNS_QUERY: i32 = 1;
    // Datastore Activity
    pub const DATASTORE_QUERY: i32 = 4;
    pub const OTHER: i32 = 99;

    /// OCSF HTTP Activity id for an HTTP method.
    pub fn http_method(method: &str) -> i32 {
        match method.to_ascii_uppercase().as_str() {
            "CONNECT" => HTTP_CONNECT,
            "DELETE" => HTTP_DELETE,
            "GET" => HTTP_GET,
            "HEAD" => HTTP_HEAD,
            "OPTIONS" => HTTP_OPTIONS,
            "POST" => HTTP_POST,
            "PUT" => HTTP_PUT,
            "TRACE" => HTTP_TRACE,
            _ => OTHER,
        }
    }

    /// Guesses the API Activity id from a cloud API operation name.
    pub fn api_operation(op: &str) -> i32 {
        let op = op.to_ascii_lowercase();
        let starts = |p: &[&str]| p.iter().any(|p| op.starts_with(p));
        if starts(&["create", "put", "add", "insert", "run", "start"]) {
            CREATE
        } else if starts(&["get", "list", "describe", "lookup", "head"]) {
            READ
        } else if starts(&["update", "modify", "set", "patch", "attach", "enable"]) {
            UPDATE
        } else if starts(&["delete", "remove", "detach", "disable", "terminate", "stop"]) {
            DELETE
        } else {
            OTHER
        }
    }
}

/// OCSF severity ids.
pub mod severity {
    pub const UNKNOWN: i32 = 0;
    pub const INFORMATIONAL: i32 = 1;
    pub const LOW: i32 = 2;
    pub const MEDIUM: i32 = 3;
    pub const HIGH: i32 = 4;
    pub const CRITICAL: i32 = 5;
    pub const FATAL: i32 = 6;
}

#[cfg(test)]
mod tests {
    use super::activity::*;

    #[test]
    fn maps_api_operations() {
        assert_eq!(api_operation("CreateAccessKey"), CREATE);
        assert_eq!(api_operation("DescribeInstances"), READ);
        assert_eq!(api_operation("DeleteBucket"), DELETE);
        assert_eq!(api_operation("ConsoleLogin"), OTHER);
    }

    #[test]
    fn maps_http_methods() {
        assert_eq!(http_method("get"), HTTP_GET);
        assert_eq!(http_method("POST"), HTTP_POST);
        assert_eq!(http_method("FOO"), OTHER);
    }
}
