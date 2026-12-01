pragma ComponentBehavior: Bound
import QtQuick

Item {
    id: emblem

    implicitWidth: 216
    implicitHeight: 216
    Accessible.role: Accessible.Graphic
    Accessible.name: qsTr("Эмблема ClamAV из ASCII-символов")

    // Each character is both a visible glyph and an entry in the colour palette.
    readonly property var rows: [
        "\\                                           /",
        " #                                         #",
        " #*               *###%%%%*               #",
        "  ##          ########%%%%%%%%%          #*",
        "  =##      ###########%%%%%%%%%%%%      ##x",
        "  x*##   %%%##############%%%%%%%%%%  ###xx",
        "   x####-xx=################%%%%%xxx*###=x",
        "   xx########################%%%%%%%###=xx",
        "    xx*%######################%%%%%%%%:xx",
        "    +xxx#######################%%%%%=xxx+",
        "    +xxxx######################%%%%=xxx=+",
        "   ++xxx=######################%%%%%xxx:++",
        "   =+xx+#######################%%%%%%xxx++",
        "  +=+x-########################%%%%%%%x:++=",
        "  ==++**#######################%%%%%%**++==",
        "  ==+++**#######--##########+#%%%%%%%**++==",
        "  ===++*+xx:###xxx########*xxx*%%=x:**+++==",
        "  ===+++x@@@oxxx+###########*xxxx@@@x+++==-",
        "   ===+=o@@@@xxo:#########%%+xxx@@@@@++====",
        "   -===-o@@@@xx@@@o####%%%=o@@oxo@@@@=+==-",
        "   =-===oo@@oxo@@@@@@%%%o@@@@@@xx@@@o====-",
        "    --===oo@ox@@@@@@@%%*@@@@@@@xo@oo====-",
        "     --===oooxoo@oooo***oo@@@@@xooo===--",
        "      --===xooooooox+++++:oooooxox===--=",
        "       ---=======+++++++++++=======---=",
        "        -----====================----",
        "          ------=============------=",
        "            --------------------:",
        "               ::-----------::=",
        "                    -:::-"
    ]

    readonly property var palette: ({
        "\\": "#ff8995", "/": "#ff8995",
        "#": "#fb495e", "%": "#e63851", "*": "#cd344f",
        "+": "#b23a50", "=": "#a03e51", "-": "#884051",
        ":": "#783e4c", "x": "#57353e", "o": "#d9c7cd", "@": "#fff9fa"
    })

    Canvas {
        anchors.fill: parent
        Accessible.ignored: true
        onPaint: {
            const ctx = getContext("2d")
            ctx.clearRect(0, 0, width, height)
            const side = Math.min(width, height)
            const cellWidth = side / emblem.rows[0].length
            const cellHeight = side / emblem.rows.length
            const left = (width - side + cellWidth) / 2
            const top = (height - side + cellHeight) / 2
            ctx.font = "bold " + Math.max(1, Math.round(cellWidth * 1.85)) + "px "
                       + (Qt.platform.os === "windows" ? "Consolas" : "monospace")
            ctx.textAlign = "center"
            ctx.textBaseline = "middle"
            for (let y = 0; y < emblem.rows.length; ++y) {
                const row = emblem.rows[y]
                for (let x = 0; x < row.length; ++x) {
                    const glyph = row[x]
                    if (glyph === " ")
                        continue
                    ctx.fillStyle = emblem.palette[glyph]
                    ctx.fillText(glyph, left + x * cellWidth, top + y * cellHeight)
                }
            }
        }
    }
}
