use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    pub version: u32,
    pub name: String,
    pub expected_code_hash: Option<String>,
    pub fields: Vec<Field>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    pub layout: Layout,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Layout {
    Uint { bits: u16 },
    Bool,
    Bytes { length: usize },
    Text { length: usize },
    Array { length: Length, item: Box<Layout> },
}
#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Length {
    Fixed { count: usize },
    Prefix { bits: u16, max: usize },
    Remaining,
}
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    values: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self.offset.checked_add(len).ok_or("schema size overflow")?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or("state is shorter than the schema requires")?;
        self.offset = end;
        Ok(slice)
    }
    fn uint(&mut self, bits: u16) -> Result<u128, String> {
        if ![8, 16, 32, 64, 128].contains(&bits) {
            return Err("uint width must be 8, 16, 32, 64 or 128 bits".into());
        }
        let mut n = [0; 16];
        n[..bits as usize / 8].copy_from_slice(self.take(bits as usize / 8)?);
        Ok(u128::from_le_bytes(n))
    }
    fn decode(&mut self, layout: &Layout, depth: usize) -> Result<Value, String> {
        self.values += 1;
        if depth > 16 || self.values > 8192 {
            return Err("schema exceeds the nesting or value limit".into());
        }
        match layout {
            Layout::Uint { bits } => Ok(json!(self.uint(*bits)?.to_string())),
            Layout::Bool => match self.uint(8)? {
                0 => Ok(json!(false)),
                1 => Ok(json!(true)),
                _ => Err("bool must be encoded as 0 or 1".into()),
            },
            Layout::Bytes { length } => Ok(json!(hex::encode(self.take(*length)?))),
            Layout::Text { length } => Ok(json!(
                std::str::from_utf8(self.take(*length)?)
                    .map_err(|_| "text field contains invalid UTF-8")?
            )),
            Layout::Array { length, item } => {
                let count = match length {
                    Length::Fixed { count } => *count,
                    Length::Prefix { bits, max } => {
                        let n = usize::try_from(self.uint(*bits)?)
                            .map_err(|_| "array count exceeds platform size")?;
                        if n > *max {
                            return Err("array count exceeds schema maximum".into());
                        }
                        n
                    }
                    Length::Remaining => {
                        let width = fixed_width(item, depth + 1)?;
                        if width == 0 || (self.bytes.len() - self.offset) % width != 0 {
                            return Err(
                                "remaining bytes do not contain whole fixed-size array items"
                                    .into(),
                            );
                        }
                        (self.bytes.len() - self.offset) / width
                    }
                };
                if count > 4096 {
                    return Err("array exceeds 4096 items".into());
                }
                let values = (0..count)
                    .map(|_| self.decode(item, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(json!(values))
            }
        }
    }
}
fn fixed_width(layout: &Layout, depth: usize) -> Result<usize, String> {
    if depth > 16 {
        return Err("schema nesting exceeds limit".into());
    }
    match layout {
        Layout::Uint { bits } if [8, 16, 32, 64, 128].contains(bits) => Ok(*bits as usize / 8),
        Layout::Bool => Ok(1),
        Layout::Bytes { length } | Layout::Text { length } => Ok(*length),
        Layout::Array {
            length: Length::Fixed { count },
            item,
        } => fixed_width(item, depth + 1)?
            .checked_mul(*count)
            .ok_or("schema size overflow".into()),
        _ => Err("remaining arrays require fixed-size items".into()),
    }
}
pub fn decode(schema: &Schema, bytes: &[u8], code_hash: &str) -> Result<Value, String> {
    if schema.version != 1 {
        return Err("unsupported state schema version".into());
    }
    if let Some(expected) = &schema.expected_code_hash {
        let parsed =
            hex::decode(expected).map_err(|_| "schema expected_code_hash must be 32-byte hex")?;
        if parsed.len() != 32 {
            return Err("schema expected_code_hash must be 32-byte hex".into());
        }
        if hex::encode(parsed) != code_hash {
            return Err("schema expected_code_hash differs from the observed account code".into());
        }
    }
    if schema.fields.len() > 256 {
        return Err("schema exceeds 256 fields".into());
    }
    let mut cursor = Cursor {
        bytes,
        offset: 0,
        values: 0,
    };
    let mut fields = Map::new();
    let mut names = BTreeSet::new();
    for field in &schema.fields {
        if field.name.is_empty() || !names.insert(&field.name) {
            return Err("schema field names must be nonempty and unique".into());
        }
        let decoded = cursor
            .decode(&field.layout, 0)
            .map_err(|error| format!("{}: {error}", field.name))?;
        fields.insert(field.name.clone(), decoded);
    }
    if cursor.offset != bytes.len() {
        return Err(format!(
            "schema leaves {} unconsumed state bytes",
            bytes.len() - cursor.offset
        ));
    }
    Ok(
        json!({"name":schema.name,"code_hash_bound":schema.expected_code_hash.is_some(),"bytes_consumed":cursor.offset,"fields":fields}),
    )
}
