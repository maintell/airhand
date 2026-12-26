use openh264::decoder::Decoder;
use openh264::formats::YUVSource;

/// 只解一帧关键帧（IDR），返回 RGB8（w*h*3）
pub fn decode_h264_keyframe(data: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let mut dec = Decoder::new().map_err(|e| format!("can't start the H.264 decoder: {e}"))?;
    let yuv = dec
        .decode(data)
        .map_err(|e| format!("can't decode the keyframe: {e}"))?
        .ok_or_else(|| "the keyframe contained no picture".to_string())?;
    let (w, h) = yuv.dimensions();
    if (w as u32, h as u32) != (width, height) {
        return Err(format!("decoded frame is {w}x{h}, expected {width}x{height}"));
    }
    let mut rgb = vec![0u8; yuv.rgb8_len()];
    yuv.write_rgb8(&mut rgb);
    Ok(rgb)
}

/// 把 `sw × sh` 等比缩到长边不超过 `long_edge` 所需的 `max_width`（宽高相等时按宽算）
pub fn fit_long_edge(sw: u32, sh: u32, long_edge: u32) -> u32 {
    let long = sw.max(sh).max(1);
    if long <= long_edge {
        return sw;
    }
    if sw >= sh {
        long_edge
    } else {
        (((sw as u64) * (long_edge as u64) + (long as u64) / 2) / (long as u64)).max(1) as u32
    }
}

pub fn downscale_rgb(src: &[u8], sw: u32, sh: u32, max_width: u32) -> (Vec<u8>, u32, u32) {
    if max_width == 0 || sw <= max_width || sw == 0 || sh == 0 {
        return (src.to_vec(), sw, sh);
    }
    let dw = max_width;
    let dh = (((sh as u64) * (dw as u64) + (sw as u64) / 2) / (sw as u64)).max(1) as u32;
    let mut out = vec![0u8; (dw as usize) * (dh as usize) * 3];
    for y in 0..dh {
        let sy = ((y as u64) * (sh as u64) / (dh as u64)) as usize;
        for x in 0..dw {
            let sx = ((x as u64) * (sw as u64) / (dw as u64)) as usize;
            let si = (sy * sw as usize + sx) * 3;
            let di = (y as usize * dw as usize + x as usize) * 3;
            out[di..di + 3].copy_from_slice(&src[si..si + 3]);
        }
    }
    (out, dw, dh)
}

pub fn crop_rgb(src: &[u8], sw: u32, sh: u32, x: u32, y: u32, w: u32, h: u32) -> Result<Vec<u8>, String> {
    if w == 0 || h == 0 {
        return Err("crop width and height must be positive".into());
    }
    let x_end = x.checked_add(w).ok_or("crop region overflows")?;
    let y_end = y.checked_add(h).ok_or("crop region overflows")?;
    if x_end > sw || y_end > sh {
        return Err(format!("crop region ({x}, {y}, {w}x{h}) is outside {sw}x{sh}"));
    }
    let need = (sw as usize)
        .checked_mul(sh as usize)
        .and_then(|n| n.checked_mul(3))
        .ok_or("source image is too large")?;
    if src.len() < need {
        return Err(format!("source image has {} bytes, expected at least {need}", src.len()));
    }
    let row_bytes = (w as usize).checked_mul(3).ok_or("crop width is too large")?;
    let out_len = row_bytes.checked_mul(h as usize).ok_or("crop region is too large")?;
    let mut out = vec![0u8; out_len];
    for row in 0..h as usize {
        let src_start = ((y as usize + row) * sw as usize + x as usize) * 3;
        let dst_start = row * row_bytes;
        out[dst_start..dst_start + row_bytes].copy_from_slice(&src[src_start..src_start + row_bytes]);
    }
    Ok(out)
}

pub fn encode_png_rgb(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(rgb).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscale_keeps_aspect_and_reduces() {
        let src = vec![255u8; 4 * 2 * 3];
        let (out, w, h) = downscale_rgb(&src, 4, 2, 2);
        assert_eq!((w, h), (2, 1));
        assert_eq!(out.len(), 2 * 1 * 3);
        let (same, w, h) = downscale_rgb(&src, 4, 2, 0);
        assert_eq!((w, h), (4, 2));
        assert_eq!(same.len(), src.len());
    }

    #[test]
    fn fit_long_edge_caps_landscape_and_portrait() {
        assert_eq!(fit_long_edge(1920, 1080, 2560), 1920);
        assert_eq!(fit_long_edge(3840, 2160, 2560), 2560);
        assert_eq!(fit_long_edge(1440, 3840, 2560), 960);
        assert_eq!(fit_long_edge(2560, 1080, 2560), 2560);
    }

    #[test]
    fn crop_copies_the_requested_pixels() {
        // 3x2 image with a unique byte per pixel (r=g=b)
        let src = [0u8, 1, 2, 3, 4, 5].into_iter().flat_map(|v| [v, v, v]).collect::<Vec<u8>>();
        let out = crop_rgb(&src, 3, 2, 1, 1, 2, 1).unwrap();
        assert_eq!(out, vec![4, 4, 4, 5, 5, 5]);
        assert!(crop_rgb(&src, 3, 2, 2, 0, 2, 1).is_err());
        assert!(crop_rgb(&src, 3, 2, 0, 0, 0, 1).is_err());
    }

    #[test]
    fn png_has_signature_and_ihdr_size() {
        let rgb = vec![10u8; 8 * 4 * 3];
        let png = encode_png_rgb(8, 4, &rgb).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 4);
    }
}
