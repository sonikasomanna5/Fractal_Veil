import os
import numpy as np
import matplotlib.pyplot as plt


def generate_fractal(path: str, width: int = 512, height: int = 512, max_iter: int = 80) -> str:
    """
    Generates a Mandelbrot-style fractal and saves as PNG.
    """
    re = np.linspace(-2.0, 1.0, width)
    im = np.linspace(-1.5, 1.5, height)
    c = re[np.newaxis, :] + 1j * im[:, np.newaxis]
    z = np.zeros_like(c)
    div_time = np.zeros(c.shape, dtype=int)

    mask = np.ones(c.shape, dtype=bool)
    for i in range(max_iter):
        z[mask] = z[mask] * z[mask] + c[mask]
        mask_new = np.abs(z) < 2
        div_now = mask & (~mask_new)
        div_time[div_now] = i
        mask = mask_new

    plt.figure(figsize=(4, 4), dpi=128)
    plt.axis("off")
    plt.imshow(div_time, cmap="inferno")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    plt.tight_layout(pad=0)
    plt.savefig(path, bbox_inches="tight", pad_inches=0)
    plt.close()
    return path
