"""Configura la ventana Finder del DMG sin requerir permisos de automatización."""

from pathlib import Path
import sys

from ds_store import DSStore
from mac_alias import Alias
from PIL import Image, ImageDraw, ImageFont


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    name = "Arial Bold.ttf" if bold else "Arial.ttf"
    return ImageFont.truetype(f"/System/Library/Fonts/Supplemental/{name}", size)


def main(volume: Path) -> None:
    # TMPDIR puede usar /var mientras statfs devuelve /private/var. El alias
    # debe calcularse con la ruta canónica para quedar relativo al volumen.
    volume = volume.resolve()
    background = volume / ".background"
    background.mkdir()
    image_path = background / "instalar.png"
    image = Image.new("RGB", (600, 360), "#f7fafc")
    draw = ImageDraw.Draw(image)
    draw.text(
        (300, 34), "Instala Hercules", font=font(26, True),
        fill="#20354b", anchor="mt",
    )
    draw.text(
        (300, 75), "Mueve el archivo a Aplicaciones para instalar",
        font=font(16), fill="#20354b", anchor="mt",
    )
    draw.line([(265, 190), (330, 190)], fill="#20354b", width=6)
    draw.line([(312, 173), (330, 190), (312, 207)], fill="#20354b", width=6, joint="curve")
    draw.text(
        (300, 313), "Después, abre Hercules desde Aplicaciones.",
        font=font(14), fill="#20354b", anchor="mt",
    )
    image.save(image_path)

    with DSStore.open(str(volume / ".DS_Store"), "w+") as store:
        store["."]["vstl"] = ("type", b"icnv")
        store["."]["bwsp"] = {
            "WindowBounds": "{{180, 180}, {600, 360}}",
            "ShowToolbar": False,
            "ShowSidebar": False,
            "ShowStatusBar": False,
            "ShowTabView": False,
            "ContainerShowSidebar": False,
        }
        store["."]["icvp"] = {
            "viewOptionsVersion": 1,
            "backgroundType": 2,
            "backgroundImageAlias": Alias.for_file(str(image_path.resolve())).to_bytes(),
            "iconSize": 112.0,
            "textSize": 14.0,
            "arrangeBy": "none",
            "labelOnBottom": True,
            "showIconPreview": True,
            "gridSpacing": 100.0,
            "gridOffsetX": 0.0,
            "gridOffsetY": 0.0,
        }
        store["Hercules.app"]["Iloc"] = (150, 195)
        store["Applications"]["Iloc"] = (445, 195)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
