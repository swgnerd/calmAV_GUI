import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts

Item {
    id: report
    objectName: "reportPane"

    property bool fullMode: false
    readonly property bool hasResult: scanner.phase !== "idle"
    readonly property string filePath: scanner.filePath
    readonly property string fileName: filePath.slice(Math.max(filePath.lastIndexOf("/"), filePath.lastIndexOf("\\")) + 1)
    readonly property string mono: Qt.platform.os === "windows" ? "Consolas" : "monospace"
    readonly property int inset: width < 360 ? 12 : 18
    readonly property bool compactPanels: height < 190
    readonly property int panelGap: compactPanels ? 6 : 10
    readonly property int minTerminalHeight: Math.min(height, compactPanels ? 50 : Math.round(height * 0.38))
    clip: true

    component TextButton: Basic.Button {
        id: action
        implicitWidth: label.implicitWidth + 18
        implicitHeight: 28
        focusPolicy: Qt.StrongFocus
        hoverEnabled: true

        contentItem: Text {
            id: label
            text: action.text
            color: action.down ? "#101010" : action.hovered ? "white" : "#dfdfdf"
            font.pixelSize: 12
            font.weight: Font.Medium
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: Text.AlignHCenter
        }
        background: Rectangle {
            radius: 4
            color: action.down ? "#e5e5e5" : action.hovered || action.checked ? "#383838" : "#292929"
            border.color: action.visualFocus ? "white" : "transparent"
        }
    }

    Rectangle {
        id: terminalPanel
        objectName: "proTerminal"
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        height: !visible ? 0 : report.hasResult
            ? Math.max(0, resultPanel.y - report.panelGap) : report.height
        visible: report.fullMode
        radius: 6
        color: "#161616"

        ColumnLayout {
            anchors.fill: parent
            anchors.leftMargin: report.inset
            anchors.rightMargin: report.inset
            anchors.topMargin: 5
            anchors.bottomMargin: 5
            spacing: 4

            Text {
                Layout.fillWidth: true
                text: "Терминал ClamAV"
                color: "#a9a9a9"
                font.family: report.mono
                font.pixelSize: 12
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
                    font.family: report.mono
                    font.pixelSize: 13
                    color: "#dedede"
                    selectionColor: "#575757"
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
                    text: report.hasResult ? "Ожидание запуска ClamAV…" : "Выберите файл для запуска ClamAV."
                    wrapMode: Text.WordWrap
                    color: "#a9a9a9"
                    font.family: terminalOutput.font.family
                    font.pixelSize: terminalOutput.font.pixelSize
                }


                ScrollBar.vertical: Basic.ScrollBar {
                    contentItem: Rectangle {
                        implicitWidth: 4
                        radius: 2
                        color: "#797979"
                    }
                }
            }
        }
    }

    Rectangle {
        id: resultPanel
        objectName: "resultCard"
        anchors.left: parent.left
        anchors.right: parent.right
        readonly property int verticalInset: report.compactPanels ? 4 : 12
        implicitHeight: Math.ceil(body.implicitHeight) + 2 * verticalInset
        height: Math.max(0, Math.min(implicitHeight, report.fullMode
            ? report.height - report.minTerminalHeight - report.panelGap : report.height))
        y: report.fullMode ? report.height - height : Math.round((report.height - height) / 2)
        visible: report.hasResult
        color: "#191919"
        radius: 8

        Basic.ScrollView {
            id: resultScroll
            anchors.fill: parent
            anchors.leftMargin: report.inset
            anchors.rightMargin: 5
            anchors.topMargin: resultPanel.verticalInset
            anchors.bottomMargin: resultPanel.verticalInset
            rightPadding: report.inset - 5
            clip: true
            contentWidth: availableWidth
            contentHeight: body.implicitHeight
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

            ColumnLayout {
                id: body
                width: resultScroll.availableWidth
                spacing: report.compactPanels ? 3 : 5

                Text {
                    Layout.fillWidth: true
                    color: "#b5b5b5"
                    text: scanner.busy ? "Проверка файла" : "Результат проверки"
                    font.pixelSize: 12
                }

                Text {
                    objectName: "verdictLabel"
                    Layout.fillWidth: true
                    text: scanner.verdict
                    color: "#f5f5f5"
                    textFormat: Text.PlainText
                    font.pixelSize: report.width < 375 ? 18 : 21
                    font.weight: Font.DemiBold
                    wrapMode: Text.Wrap
                }

                Text {
                    id: selectedFile
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: report.fileName || report.filePath
                    elide: Text.ElideMiddle
                    color: "#cbcbcb"
                    textFormat: Text.PlainText
                    font.family: report.mono
                    font.pixelSize: 12
                    Accessible.name: report.filePath
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.topMargin: 3
                    spacing: 6

                    TextButton {
                        id: detailToggle
                        objectName: "detailsToggle"
                        visible: report.filePath.length > 0 || scanner.details.length > 0 ||
                                 (!report.fullMode && scanner.technicalLog.length > 0)
                        text: checked ? "Скрыть детали" : "Подробнее"
                        checkable: true
                    }
                    TextButton {
                        objectName: "scanActionButton"
                        visible: scanner.busy || report.filePath.length > 0
                        text: scanner.busy ? "Отменить" : "Проверить ещё раз"
                        onClicked: scanner.busy ? scanner.cancel() : scanner.rescan()
                    }
                    TextButton {
                        objectName: "retryUpdateButton"
                        visible: database.canRetry && !database.updating
                        text: "Обновить базу"
                        onClicked: database.retry()
                    }
                }

                Text {
                    Layout.fillWidth: true
                    Layout.topMargin: 3
                    visible: detailToggle.checked && text.length > 0
                    text: report.filePath
                    color: "#bcbcbc"
                    font.family: report.mono
                    font.pixelSize: 12
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                }
                Text {
                    Layout.fillWidth: true
                    visible: detailToggle.checked && text.length > 0
                    text: scanner.details
                    color: "#e5e5e5"
                    font.pixelSize: 13
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                }
                TextEdit {
                    objectName: "technicalLogText"
                    Layout.fillWidth: true
                    Layout.topMargin: 3
                    visible: detailToggle.checked && !report.fullMode && text.length > 0
                    text: detailToggle.checked && !report.fullMode ? scanner.technicalLog : ""
                    color: "#bcbcbc"
                    selectionColor: "#555555"
                    selectedTextColor: "white"
                    font.family: report.mono
                    font.pixelSize: 12
                    readOnly: true
                    selectByMouse: true
                    activeFocusOnTab: true
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    Accessible.name: "Вывод ClamAV"
                }
            }
        }
    }

    onFilePathChanged: {
        if (detailToggle) {
            detailToggle.checked = false
            resultScroll.contentItem.contentY = 0
        }
    }
}