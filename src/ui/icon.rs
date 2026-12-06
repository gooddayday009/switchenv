use cpui::Bitmap;

/// Render a crisp 32x32 RGBA SwitchEnv brand icon:
/// Fluent blue (#005FB8) rounded square with clean white opposite arrows (`⇄`).
pub fn brand_rgba_32() -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    let mut buf = vec![0u8; W * H * 4];

    // Background: #005FB8 rounded square with radius 6px, 1px margin
    let (bg_r, bg_g, bg_b) = (0x00u8, 0x5fu8, 0xb8u8);
    let radius = 6.0f32;
    let min_x = 1.0f32;
    let max_x = 30.0f32;
    let min_y = 1.0f32;
    let max_y = 30.0f32;

    for y in 0..H {
        for x in 0..W {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            // Signed distance to rounded box
            let cx = fx.clamp(min_x + radius, max_x - radius);
            let cy = fy.clamp(min_y + radius, max_y - radius);
            let dx = fx - cx;
            let dy = fy - cy;
            let dist = (dx * dx + dy * dy).sqrt() - radius;
            let alpha = (0.5 - dist).clamp(0.0, 1.0);
            if alpha > 0.0 {
                let idx = (y * W + x) * 4;
                buf[idx] = bg_r;
                buf[idx + 1] = bg_g;
                buf[idx + 2] = bg_b;
                buf[idx + 3] = (alpha * 255.0).round() as u8;
            }
        }
    }

    let mut set_white = |x: i32, y: i32| {
        if x >= 0 && y >= 0 && (x as usize) < W && (y as usize) < H {
            let idx = (y as usize * W + x as usize) * 4;
            buf[idx] = 255;
            buf[idx + 1] = 255;
            buf[idx + 2] = 255;
            buf[idx + 3] = 255;
        }
    };

    // Top arrow (pointing right): shaft y=11..=12, x=7..=23; arrowhead at x=24
    for x in 7..=23 {
        set_white(x, 11);
        set_white(x, 12);
    }
    for step in 0..=4 {
        set_white(24 - step, 11 - step);
        set_white(23 - step, 11 - step);
        set_white(24 - step, 12 + step);
        set_white(23 - step, 12 + step);
    }

    // Bottom arrow (pointing left): shaft y=19..=20, x=8..=24; arrowhead at x=7
    for x in 8..=24 {
        set_white(x, 19);
        set_white(x, 20);
    }
    for step in 0..=4 {
        set_white(7 + step, 19 - step);
        set_white(8 + step, 19 - step);
        set_white(7 + step, 20 + step);
        set_white(8 + step, 20 + step);
    }

    buf
}

pub fn brand_bitmap() -> Bitmap {
    Bitmap::from_rgba(32, 32, brand_rgba_32()).expect("valid 32x32 RGBA bitmap")
}
