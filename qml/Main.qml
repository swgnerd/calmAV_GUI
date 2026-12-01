import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Basic as Basic
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: window

    width: 760
    height: 560
    minimumWidth: 420
    minimumHeight: 360
    visible: true
    title: "Инспектор файлов · ClamAV"
    color: "#f4f6f5"

    readonly property color ink: "#162723"
    readonly property color muted: "#4b5e56"
    readonly property color borderColor: "#c5d0ca"
    readonly property color accent: "#176348"
    readonly property color errorColor: "#982f35"

    component ActionButton: Basic.Button {
        id: action

        property bool primary: false
        leftPadding: 17
        rightPadding: 17
        topPadding: 10
        bottomPadding: 10
        implicitHeight: 40
        focusPolicy: Qt.StrongFocus
        font.pixelSize: 14
        font.weight: Font.DemiBold

        contentItem: Text {
            text: action.text
            font: action.font
            textFormat: Text.PlainText
            color: action.enabled ? (action.primary ? "white" : window.ink) : "#58665f"
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }

        background: Rectangle {
            radius: 6
            color: {
                if (!action.enabled)
                    return "#e3e8e4"
                if (action.primary)
                    return action.down ? "#0c422e" : action.hovered ? "#12573e" : window.accent
                return action.down ? "#dce5df" : action.hovered ? "#edf2ef" : "white"
            }
            border.color: action.visualFocus ? "#205ead" : action.primary && action.enabled ? color : window.borderColor
            border.width: action.visualFocus ? 3 : 1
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
        enabled: !scanner.busy && !fileDialog.visible
        onActivated: fileDialog.open()
    }

    Shortcut {
        sequence: "Escape"
        enabled: scanner.busy
        onActivated: scanner.cancel()
    }

    ScrollView {
        id: scroll
        anchors.fill: parent
        leftPadding: width < 550 ? 20 : 36
        rightPadding: leftPadding
        topPadding: 28
        bottomPadding: 24
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        clip: true

        ColumnLayout {
            width: scroll.availableWidth
            spacing: 16

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Text {
                    Layout.fillWidth: true
                    text: "Проверка файла"
                    font.pixelSize: 30
                    font.weight: Font.DemiBold
                    color: window.ink
                    wrapMode: Text.WordWrap
                }

                ActionButton {
                    id: proToggle
                    objectName: "proToggle"
                    text: "Pro"
                    checkable: true
                    primary: checked
                    Accessible.name: "Режим Pro"
                    Accessible.description: "Показать терминал ClamAV"
                    ToolTip.visible: hovered
                    ToolTip.text: checked ? "Скрыть терминал ClamAV" : "Показать терминал ClamAV"
                }
            }

            Rectangle {
                Layout.fillWidth: true
                implicitHeight: selection.implicitHeight + 40
                radius: 10
                color: "white"
                border.color: window.borderColor

                ColumnLayout {
                    id: selection
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 20
                    spacing: 10

                    Text {
                        Layout.fillWidth: true
                        text: "Файл для проверки"
                        font.pixelSize: 16
                        font.weight: Font.DemiBold
                        color: window.ink
                    }

                    Text {
                        Layout.fillWidth: true
                        text: scanner.filePath || "Выберите файл на компьютере. Проверка начнётся автоматически."
                        textFormat: Text.PlainText
                        wrapMode: Text.WrapAnywhere
                        font.pixelSize: 14
                        color: window.muted
                    }

                    Flow {
                        Layout.fillWidth: true
                        Layout.topMargin: 3
                        spacing: 8
                        Layout.preferredHeight: childrenRect.height

                        ActionButton {
                            objectName: "chooseFileButton"
                            text: "Выбрать файл"
                            primary: true
                            enabled: !scanner.busy
                            onClicked: fileDialog.open()
                        }

                        ActionButton {
                            visible: scanner.busy || scanner.filePath.length > 0
                            text: scanner.busy ? "Отменить" : "Проверить ещё раз"
                            onClicked: {
                                if (scanner.busy)
                                    scanner.cancel()
                                else
                                    scanner.rescan()
                            }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                visible: scanner.busy || scanner.verdict.length > 0 || scanner.phase === "error" || scanner.phase === "finished"
                implicitHeight: result.implicitHeight + 36
                radius: 10
                color: "white"
                border.color: window.borderColor

                ColumnLayout {
                    id: result
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 18
                    spacing: 6

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10

                        Basic.BusyIndicator {
                            running: scanner.busy
                            visible: running
                            implicitWidth: 26
                            implicitHeight: 26
                        }

                        Text {
                            Layout.fillWidth: true
                            text: scanner.phase === "waiting" ? "Ожидание базы ClamAV"
                                    : scanner.busy ? "Идёт проверка" : "Результат проверки"
                            font.pixelSize: 16
                            font.weight: Font.DemiBold
                            color: window.ink
                            wrapMode: Text.WordWrap
                        }
                    }

                    Text {
                        objectName: "verdictLabel"
                        Layout.fillWidth: true
                        visible: text.length > 0
                        text: scanner.verdict
                        textFormat: Text.PlainText
                        font.pixelSize: 17
                        font.weight: Font.DemiBold
                        color: {
                            switch (scanner.resultKind) {
                            case "clean": return window.accent
                            case "detection": return "#a51f33"
                            case "partial": return "#80500b"
                            case "error": return "#803849"
                            default: return window.ink
                            }
                        }
                        wrapMode: Text.Wrap
                    }

                    Text {
                        Layout.fillWidth: true
                        visible: text.length > 0
                        text: scanner.details
                        textFormat: Text.PlainText
                        font.pixelSize: 14
                        color: window.muted
                        wrapMode: Text.Wrap
                    }

                    ActionButton {
                        id: logToggle
                        objectName: "logToggle"
                        visible: !proToggle.checked && scanner.technicalLog.length > 0
                        text: checked ? "Скрыть вывод ClamAV" : "Вывод ClamAV"
                        checkable: true
                        onVisibleChanged: if (!visible) checked = false
                    }

                    ScrollView {
                        Layout.fillWidth: true
                        Layout.preferredHeight: Math.min(196, logText.contentHeight + 20)
                        visible: logToggle.visible && logToggle.checked
                        clip: true
                        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                        Basic.TextArea {
                            id: logText
                            objectName: "technicalLogText"
                            text: scanner.technicalLog
                            textFormat: TextEdit.PlainText
                            wrapMode: TextEdit.WrapAnywhere
                            readOnly: true
                            selectByMouse: true
                            font.pixelSize: 13
                            color: window.ink
                            background: Rectangle {
                                radius: 5
                                color: "#f4f6f5"
                                border.color: window.borderColor
                            }
                        }
                    }
                }
            }

            Rectangle {
                id: terminalPanel
                objectName: "proTerminal"
                Layout.fillWidth: true
                Layout.preferredHeight: Math.max(154, Math.min(260, window.height * 0.38))
                visible: proToggle.checked
                radius: 8
                color: "#16231e"
                border.color: terminalOutput.activeFocus ? "#6ed3ae" : "#263e33"
                border.width: terminalOutput.activeFocus ? 2 : 1

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 9

                    Text {
                        text: "Терминал ClamAV"
                        color: "#e9f4ed"
                        font.pixelSize: 14
                        font.weight: Font.DemiBold
                    }

                    Flickable {
                        id: terminalViewport
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        flickableDirection: Flickable.VerticalFlick
                        boundsBehavior: Flickable.StopAtBounds
                        contentWidth: width
                        contentHeight: Math.max(height, terminalOutput.contentHeight)
                        property real previousEnd: 0

                        function updateEnd() {
                            const wasAtEnd = contentY >= previousEnd - 2
                            const end = Math.max(0, contentHeight - height)
                            previousEnd = end
                            if (wasAtEnd || contentY > end)
                                contentY = end
                        }

                        onContentHeightChanged: updateEnd()
                        onHeightChanged: updateEnd()

                        TextEdit {
                            id: terminalOutput
                            objectName: "terminalOutput"
                            width: Math.max(0, terminalViewport.width - 14)
                            height: Math.max(terminalViewport.height, contentHeight)
                            font.family: Qt.platform.os === "windows" ? "Consolas" : "monospace"
                            font.pixelSize: 13
                            color: "#e1eee6"
                            selectionColor: "#40755e"
                            selectedTextColor: "white"
                            textFormat: TextEdit.PlainText
                            wrapMode: TextEdit.WrapAnywhere
                            readOnly: true
                            selectByMouse: true
                            persistentSelection: true
                            activeFocusOnTab: true
                            Accessible.name: "Журнал команд и вывода ClamAV"

                            function syncText() {
                                const next = scanner.terminalText
                                const previous = text
                                if (next === previous)
                                    return
                                // Appending leaves an existing selection available to copy.
                                if (previous.length > 0 && next.startsWith(previous))
                                    insert(length, next.slice(previous.length))
                                else
                                    text = next
                            }

                            Keys.onPressed: function(event) {
                                if (event.key === Qt.Key_PageUp || event.key === Qt.Key_PageDown) {
                                    const step = event.key === Qt.Key_PageUp ? -1 : 1
                                    const end = Math.max(0, terminalViewport.contentHeight - terminalViewport.height)
                                    terminalViewport.contentY = Math.max(0, Math.min(end,
                                        terminalViewport.contentY + step * terminalViewport.height))
                                    event.accepted = true
                                }
                            }

                            Component.onCompleted: syncText()
                            Connections {
                                target: scanner
                                function onTerminalChanged() { terminalOutput.syncText() }
                            }
                        }

                        Text {
                            width: terminalOutput.width
                            visible: terminalOutput.length === 0
                            text: "После выбора файла здесь появятся команда и вывод ClamAV."
                            wrapMode: Text.WordWrap
                            color: "#abc1b3"
                            font.family: terminalOutput.font.family
                            font.pixelSize: terminalOutput.font.pixelSize
                        }

                        ScrollBar.vertical: Basic.ScrollBar {
                            contentItem: Rectangle {
                                implicitWidth: 6
                                radius: 3
                                color: "#87a493"
                            }
                        }
                    }
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.topMargin: 2
                spacing: 6

                Text {
                    objectName: "databaseStatusLabel"
                    Layout.fillWidth: true
                    text: database.status
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font.pixelSize: 14
                    color: window.ink
                    Accessible.role: Accessible.StaticText
                    Accessible.name: text
                }

                ActionButton {
                    objectName: "retryUpdateButton"
                    visible: database.canRetry && !database.updating
                    text: "Повторить обновление"
                    onClicked: database.retry()
                }

                Text {
                    Layout.fillWidth: true
                    text: scanner.enginePath ? "Сканер ClamAV · " + scanner.enginePath : "Сканер ClamAV не найден"
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                    font.pixelSize: 12
                    color: window.muted
                }
            }
        }
    }
}
