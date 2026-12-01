import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Basic as Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import QtQuick.Window

ApplicationWindow {
    id: window

    width: 580
    height: 560
    minimumWidth: 380
    minimumHeight: 395
    visible: true
    title: "File Inspector · ClamAV"
    color: palette.window
    font.family: Qt.platform.os === "windows" ? "Segoe UI" : "sans-serif"
    palette.window: "#111111"
    palette.windowText: "#f4f4f4"
    palette.text: "#f4f4f4"
    palette.highlight: "#dddddd"
    palette.highlightedText: "#101010"
    palette.button: "#252525"
    palette.buttonText: "#eeeeee"

    readonly property string mono: Qt.platform.os === "windows" ? "Consolas" : "monospace"
    readonly property bool fullMode: fullButton.checked
    readonly property bool hasPanel: fullMode || scanner.phase !== "idle"
    readonly property bool compact: height < 500 || width < 450
    readonly property bool canOpen: !scanner.busy && !fileDialog.visible && !about.visible
    property string inputMessage: ""
    property int previousVisibility: Window.Windowed

    function toggleFullScreen() {
        if (visibility === Window.FullScreen) {
            visibility = previousVisibility
        } else {
            previousVisibility = visibility === Window.Maximized ? Window.Maximized : Window.Windowed
            showFullScreen()
        }
    }

    function pasteFile() {
        inputMessage = scanner.scanClipboardFile() ? "" : "Скопируйте один файл или полный путь к нему."
    }

    Connections {
        target: scanner
        function onStateChanged() { window.inputMessage = "" }
    }

    component TextButton: Basic.Button {
        id: action
        implicitHeight: 34
        implicitWidth: Math.max(54, contentItem.implicitWidth + 22)
        leftPadding: 11
        rightPadding: 11
        focusPolicy: Qt.StrongFocus
        hoverEnabled: true

        contentItem: Text {
            text: action.text
            color: !action.enabled ? "#737373" : action.checked ? "#141414" : action.hovered ? "white" : "#bcbcbc"
            font: action.font
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
        background: Rectangle {
            radius: 7
            color: action.checked ? "#e5e5e5" : action.down ? "#383838" : action.hovered ? "#242424" : "transparent"
            border.color: "white"
            border.width: action.visualFocus ? 2 : 0
        }
    }

    FileDialog {
        id: fileDialog
        objectName: "fileDialog"
        title: "Выберите файл для проверки"
        fileMode: FileDialog.OpenFile
        onAccepted: scanner.scanFile(selectedFile)
    }

    Shortcut {
        sequences: [StandardKey.Open]
        enabled: window.canOpen
        onActivated: fileDialog.open()
    }
    Shortcut {
        sequences: [StandardKey.Paste]
        enabled: window.canOpen
        onActivated: window.pasteFile()
    }
    Shortcut {
        sequence: "F11"
        enabled: !fileDialog.visible && !about.visible
        onActivated: window.toggleFullScreen()
    }
    Shortcut {
        sequence: "Escape"
        enabled: !fileDialog.visible && !about.visible && (scanner.busy || window.visibility === Window.FullScreen)
        onActivated: {
            if (scanner.busy)
                scanner.cancel()
            else
                window.toggleFullScreen()
        }
    }

    Item {
        id: surface
        anchors.centerIn: parent
        width: Math.min(546, parent.width - (window.compact ? 32 : 52))
        height: Math.min(544, parent.height - (window.compact ? 16 : 44))

        Column {
            id: brandStack
            anchors.top: parent.top
            width: parent.width
            spacing: window.compact ? 4 : 7

            ClamLogo {
                objectName: "brandLogo"
                anchors.horizontalCenter: parent.horizontalCenter
                width: 144
                height: width
            }
            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                text: "File Inspector"
                color: "#f4f4f4"
                font.pixelSize: window.compact ? 20 : 28
                font.weight: Font.DemiBold
                font.letterSpacing: -0.8
            }
        }

        Item {
            anchors.top: brandStack.bottom
            anchors.bottom: inputFeedback.top
            width: parent.width
            visible: !window.hasPanel

            Column {
                anchors.centerIn: parent
                width: parent.width
                spacing: 5

                Item {
                    id: openingScanSlot
                    anchors.horizontalCenter: parent.horizontalCenter
                    width: Math.min(parent.width, 216)
                    height: window.compact ? 44 : 48
                }
                Row {
                    anchors.horizontalCenter: parent.horizontalCenter
                    spacing: 5
                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        text: "Перетащите файл сюда"
                        font.pixelSize: 12
                        color: "#aaaaaa"
                    }
                    TextButton {
                        id: pasteButton
                        objectName: "pasteButton"
                        enabled: window.canOpen
                        text: "Вставить  Ctrl+V"
                        font.pixelSize: 12
                        font.family: window.mono
                        leftPadding: 6
                        rightPadding: 6
                        implicitWidth: contentItem.implicitWidth + 12
                        Accessible.name: "Вставить файл или путь из буфера обмена"
                        onClicked: window.pasteFile()
                    }
                }
            }
        }

        ScanDetails {
            anchors.top: brandStack.bottom
            anchors.topMargin: window.compact ? 4 : 12
            anchors.bottom: inputFeedback.top
            anchors.bottomMargin: window.compact ? 5 : 14
            anchors.left: parent.left
            anchors.right: parent.right
            visible: window.hasPanel
            fullMode: window.fullMode
        }

        Text {
            id: inputFeedback
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: footer.top
            height: text.length ? implicitHeight + 4 : 0
            text: window.inputMessage
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            font.pixelSize: 12
            color: "#eeeeee"
            wrapMode: Text.WordWrap
        }

        Item {
            id: footer
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: window.compact ? 44 : 52

            TextButton {
                id: aboutButton
                objectName: "aboutButton"
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                text: "About"
                font.family: window.mono
                font.pixelSize: 14
                Accessible.name: "О приложении"
                onClicked: about.open()
            }

            Item {
                id: footerScanSlot
                anchors.centerIn: parent
                width: window.compact ? 96 : 128
                height: window.compact ? 38 : 42
            }

            TextButton {
                id: fullButton
                objectName: "fullButton"
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                text: "Full"
                checkable: true
                font.family: window.mono
                font.pixelSize: 14
                Accessible.name: "Расширенный режим Full"
                Accessible.description: "Показать терминал ClamAV над результатом проверки"
                ToolTip.visible: hovered && !down
                ToolTip.delay: 650
                ToolTip.text: checked ? "Скрыть терминал ClamAV" : "Показать терминал ClamAV"
            }
        }

        Basic.Button {
            id: scanButton
            objectName: "chooseFileButton"
            parent: window.hasPanel ? footerScanSlot : openingScanSlot
            anchors.fill: parent
            enabled: window.canOpen
            hoverEnabled: true
            focusPolicy: Qt.StrongFocus
            Accessible.name: "Выбрать файл для проверки"
            Accessible.description: "Выбрать файл, перетащить его или вставить через Ctrl+V"
            onClicked: fileDialog.open()

            contentItem: Item {
                Row {
                    anchors.centerIn: parent
                    spacing: window.hasPanel ? 7 : 11
                    Canvas {
                        anchors.verticalCenter: parent.verticalCenter
                        width: window.hasPanel ? 16 : 20
                        height: width
                        onPaint: {
                            const ctx = getContext("2d")
                            ctx.reset()
                            ctx.scale(width / 20, height / 20)
                            ctx.strokeStyle = "#151515"
                            ctx.lineWidth = 1.5
                            ctx.beginPath()
                            ctx.moveTo(2,7); ctx.lineTo(2,2); ctx.lineTo(7,2)
                            ctx.moveTo(13,2); ctx.lineTo(18,2); ctx.lineTo(18,7)
                            ctx.moveTo(18,13); ctx.lineTo(18,18); ctx.lineTo(13,18)
                            ctx.moveTo(7,18); ctx.lineTo(2,18); ctx.lineTo(2,13)
                            ctx.moveTo(3,10); ctx.lineTo(17,10)
                            ctx.stroke()
                        }
                    }
                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        text: drop.containsDrag && !window.hasPanel ? "Отпустите файл" : "Scan"
                        color: "#151515"
                        font.pixelSize: window.hasPanel ? 15 : 19
                        font.weight: Font.DemiBold
                    }
                }
            }
            background: Rectangle {
                radius: 9
                color: !scanButton.enabled ? "#777777" : scanButton.down ? "#c4c4c4"
                       : scanButton.hovered || drop.containsDrag ? "#ffffff" : "#e6e6e6"
                border.color: "#777777"
                border.width: scanButton.visualFocus ? 3 : 0
            }
        }
    }

    DropArea {
        id: drop
        anchors.fill: parent
        enabled: window.canOpen
        onEntered: function(drag) {
            if (!drag.hasUrls || drag.urls.length !== 1 || !drag.urls[0].toString().startsWith("file:")) {
                window.inputMessage = "Перетащите один локальный файл."
                drag.accepted = false
            } else {
                window.inputMessage = ""
            }
        }
        onDropped: function(event) {
            if (event.hasUrls && event.urls.length === 1) {
                event.acceptProposedAction()
                scanner.scanFile(event.urls[0])
            }
        }
    }

    Basic.Popup {
        id: about
        objectName: "aboutDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(window.width - 44, 384)
        padding: 21
        modal: true
        focus: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
        Overlay.modal: Rectangle { color: "#aa000000" }
        background: Rectangle { color: "#181818"; border.color: "#858585"; radius: 4 }
        contentItem: ColumnLayout {
            spacing: 12
            Text {
                Layout.fillWidth: true
                text: "О File Inspector"
                color: "white"
                font.weight: Font.DemiBold
                font.pixelSize: 22
            }
            Text {
                Layout.fillWidth: true
                text: "Приложение проверяет выбранный файл на компьютере с помощью ClamAV."
                color: "#cccccc"
                font.pixelSize: 14
                wrapMode: Text.WordWrap
            }
            Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#474747" }
            Text {
                Layout.fillWidth: true
                text: database.status
                color: "#cccccc"
                textFormat: Text.PlainText
                font.pixelSize: 13
                wrapMode: Text.Wrap
            }
            Text {
                Layout.fillWidth: true
                text: scanner.enginePath || "Сканер ClamAV не найден"
                color: "#aaaaaa"
                font.family: window.mono
                font.pixelSize: 12
                textFormat: Text.PlainText
                wrapMode: Text.WrapAnywhere
            }
            TextButton {
                visible: database.canRetry && !database.updating
                text: "Обновить базу"
                onClicked: database.retry()
            }
            TextButton {
                Layout.alignment: Qt.AlignRight
                text: "Закрыть"
                onClicked: about.close()
            }
        }
    }
}
