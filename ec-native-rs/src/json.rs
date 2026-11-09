//! 最小 JSON 解析器 —— 仅用于读取官方客户端 setting_auren.json 里的保存凭据
//! (/vpn/<url>/loginInfo/password + userName)。Swift 版用 JSONSerialization;
//! Rust 零依赖自带实现, 覆盖对象/数组/字符串转义(含 \u 代理对)/数字/布尔/null。

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn parse(s: &str) -> Result<Json, String> {
        let mut p = Parser { b: s.as_bytes(), i: 0 };
        p.ws();
        let v = p.value()?;
        p.ws();
        Ok(v)
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(map) = self {
            map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, Json)]> {
        if let Json::Obj(map) = self {
            Some(map)
        } else {
            None
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len()
            && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'n') => self.lit("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            other => Err(format!(
                "JSON 解析错误 @{}: 意外字符 {:?}",
                self.i,
                other.map(|c| c as char)
            )),
        }
    }

    fn lit(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("JSON 解析错误 @{}: 期望 {word}", self.i))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.i += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
        s.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("JSON 非法数字 {s:?}"))
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // 吃掉开头引号
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err("JSON 字符串未闭合".into()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1; // 跳过反斜杠, 指向转义字符
                    match self.peek() {
                        Some(b'"') => {
                            out.push('"');
                            self.i += 1;
                        }
                        Some(b'\\') => {
                            out.push('\\');
                            self.i += 1;
                        }
                        Some(b'/') => {
                            out.push('/');
                            self.i += 1;
                        }
                        Some(b'b') => {
                            out.push('\u{8}');
                            self.i += 1;
                        }
                        Some(b'f') => {
                            out.push('\u{c}');
                            self.i += 1;
                        }
                        Some(b'n') => {
                            out.push('\n');
                            self.i += 1;
                        }
                        Some(b'r') => {
                            out.push('\r');
                            self.i += 1;
                        }
                        Some(b't') => {
                            out.push('\t');
                            self.i += 1;
                        }
                        Some(b'u') => {
                            self.i += 1; // 跳过 'u', hex4 自己推进 4
                            let cp = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&cp) {
                                // 高代理: 需要低代理配对
                                if self.b[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    0xFFFD
                                }
                            } else {
                                cp
                            };
                            out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(format!("JSON 非法转义 @{}", self.i)),
                    }
                }
                Some(_) => {
                    let rest = std::str::from_utf8(&self.b[self.i..])
                        .map_err(|_| "JSON 非法 UTF-8".to_string())?;
                    let ch = rest.chars().next().unwrap();
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err("JSON \\u 截断".into());
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| "JSON \\u 非法".to_string())?;
        let v = u32::from_str_radix(s, 16).map_err(|_| "JSON \\u 非法".to_string())?;
        self.i += 4;
        Ok(v)
    }

    fn array(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            self.ws();
            out.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err(format!("JSON 数组缺 , 或 ] @{}", self.i)),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut out: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(format!("JSON 对象缺 key @{}", self.i));
            }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(format!("JSON 对象缺 : @{}", self.i));
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            out.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(out));
                }
                _ => return Err(format!("JSON 对象缺 , 或 }} @{}", self.i)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "vpn": {
            "vpn.tsintergy.com": {
                "loginInfo": {
                    "userName": "auren",
                    "password": "deadbeef01"
                },
                "note": "引号\"与反斜杠\\与中文 VPN"
            }
        },
        "list": [1, 2.5, true, null, "x"],
        "surrogate": "\ud83d\ude00"
    }"#;

    #[test]
    fn parses_setting_shape() {
        let j = Json::parse(SAMPLE).unwrap();
        let vpn = j.get("vpn").unwrap().as_obj().unwrap();
        let (_, entry) = &vpn[0];
        let li = entry.get("loginInfo").unwrap();
        assert_eq!(li.get("userName").unwrap().as_str(), Some("auren"));
        assert_eq!(li.get("password").unwrap().as_str(), Some("deadbeef01"));
        assert_eq!(
            entry.get("note").unwrap().as_str(),
            Some("引号\"与反斜杠\\与中文 VPN")
        );
    }

    #[test]
    fn parses_scalars() {
        let j = Json::parse(SAMPLE).unwrap();
        assert_eq!(j.get("surrogate").unwrap().as_str(), Some("😀"));
        if let Json::Arr(items) = j.get("list").unwrap() {
            assert_eq!(items.len(), 5);
            assert_eq!(items[1], Json::Num(2.5));
            assert_eq!(items[2], Json::Bool(true));
            assert_eq!(items[3], Json::Null);
        } else {
            panic!("list 不是数组");
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(Json::parse("{").is_err());
        assert!(Json::parse("{\"a\"}").is_err());
        assert!(Json::parse("[1,]").is_err());
    }
}
