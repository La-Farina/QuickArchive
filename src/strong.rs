// SPDX-License-Identifier: GPL-3.0-or-later
//! Stable stage IDs shared by chunk pipelines and the v5 solid catalog.
use anyhow::{bail, Result};
use std::io::{Read, Write};

pub const BZIP: u8 = 7;
pub const PPM6: u8 = 8;
pub const PPM10: u8 = 9;
pub const PPM16: u8 = 10;
pub const STAGES: [u8; 4] = [BZIP, PPM6, PPM10, PPM16];
const MEMORY: u32 = 8 << 20;

fn order(id: u8) -> Result<u32> {
    match id {
        PPM6 => Ok(6),
        PPM10 => Ok(10),
        PPM16 => Ok(16),
        _ => bail!("unknown PPMd stage"),
    }
}
pub fn encode(id: u8, source: &[u8]) -> Result<Vec<u8>> {
    if id == BZIP {
        let mut w = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        w.write_all(source)?;
        return Ok(w.finish()?);
    }
    let mut w = ppmd_rust::Ppmd7Encoder::new(Vec::new(), order(id)?, MEMORY)?;
    w.write_all(source)?;
    Ok(w.finish(true)?)
}
pub fn reader(id: u8, source: &[u8]) -> Result<Box<dyn Read + '_>> {
    if id == BZIP {
        return Ok(Box::new(bzip2::read::BzDecoder::new(source)));
    }
    Ok(Box::new(ppmd_rust::Ppmd7Decoder::new(
        source,
        order(id)?,
        MEMORY,
    )?))
}
