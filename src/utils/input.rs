use std::fmt::{self, Display};
use std::io::{self, BufRead, BufReader, Error, ErrorKind};

pub fn read_line_ignore_space_and_tab(max_length: usize) -> Result<String, ReadError> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut result = String::new();
    let mut utf8_buffer = Vec::new();
    let mut char_count = 0;

    loop {
        // Read the next byte
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let byte = buf[0];
        reader.consume(1);

        utf8_buffer.push(byte);

        // Attempt to decode the UTF-8 buffer
        match std::str::from_utf8(&utf8_buffer) {
            Ok(s) => {
                // Successfully decoded a character
                let c = if let Some(c) = s.chars().next() {
                    Ok(c)
                } else {
                    // Should never happen, but handle it gracefully
                    Err(ReadError::Io(Error::new(
                        ErrorKind::InvalidData,
                        "Invalid UTF-8 sequence",
                    )))
                }?;

                utf8_buffer.clear();

                if c == '\n' {
                    break;
                } else if c == ' ' || c == '\t' {
                    continue;
                }

                if char_count >= max_length {
                    return Err(ReadError::MaxLengthExceeded);
                }
                result.push(c);
                char_count += 1;
            }
            Err(e) => {
                if e.error_len().is_some() {
                    // Invalid UTF-8 sequence
                    return Err(ReadError::Utf8Error(e));
                }
                // Incomplete sequence, continue reading more bytes
            }
        }
    }

    // Check if there's an incomplete UTF-8 sequence remaining
    if !utf8_buffer.is_empty() {
        return Err(ReadError::Utf8Error(
            std::str::from_utf8(&utf8_buffer).unwrap_err(),
        ));
    }

    Ok(result)
}

#[derive(Debug)]
pub enum ReadError {
    Io(Error),
    MaxLengthExceeded,
    Utf8Error(std::str::Utf8Error),
}

impl From<Error> for ReadError {
    fn from(e: Error) -> Self {
        ReadError::Io(e)
    }
}

impl Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Io(e) => write!(f, "IO error: {}", e),
            ReadError::MaxLengthExceeded => write!(f, "Maximum length exceeded"),
            ReadError::Utf8Error(e) => write!(f, "UTF-8 error: {}", e),
        }
    }
}
