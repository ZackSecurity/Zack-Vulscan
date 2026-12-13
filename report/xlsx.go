// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"fmt"
	"strings"

	"Zack-Vulscan-v2/scanner"
	"github.com/xuri/excelize/v2"
)

func GenerateXLSX(path string, assets []scanner.AliveAsset) error {
	xf := excelize.NewFile()
	const sheet = "Alive Assets"

	xf.SetSheetName("Sheet1", sheet)
	xf.SetActiveSheet(0)

	xf.SetCellValue(sheet, "A1", "URL")
	xf.SetCellValue(sheet, "B1", "Title")
	xf.SetCellValue(sheet, "C1", "Status Code")
	xf.SetCellValue(sheet, "D1", "Fingerprints")

	headerStyle, _ := xf.NewStyle(&excelize.Style{
		Alignment: &excelize.Alignment{Horizontal: "left"},
		Font:      &excelize.Font{Family: "Calibri", Size: 12},
	})
	xf.SetCellStyle(sheet, "A1", "D1", headerStyle)

	xf.SetColWidth(sheet, "A", "A", 50)
	xf.SetColWidth(sheet, "B", "B", 60)
	xf.SetColWidth(sheet, "C", "C", 10)
	xf.SetColWidth(sheet, "D", "D", 60)

	// Sort: assets with fingerprints first, assets without fingerprints last.
	withFP := make([]scanner.AliveAsset, 0)
	withoutFP := make([]scanner.AliveAsset, 0)
	for _, a := range assets {
		if len(a.MatchedFPs) > 0 {
			withFP = append(withFP, a)
		} else {
			withoutFP = append(withoutFP, a)
		}
	}
	sorted := append(withFP, withoutFP...)

	dataStyle, _ := xf.NewStyle(&excelize.Style{
		Alignment: &excelize.Alignment{Horizontal: "left"},
		Font:      &excelize.Font{Family: "Calibri", Size: 12},
	})

	for i, a := range sorted {
		row := i + 2
		title := ""
		statusCode := 0
		if a.Response != nil {
			title = a.Response.Title
			statusCode = a.Response.StatusCode
		}
		xf.SetCellValue(sheet, fmt.Sprintf("A%d", row), a.URL)
		xf.SetCellValue(sheet, fmt.Sprintf("B%d", row), title)
		xf.SetCellValue(sheet, fmt.Sprintf("C%d", row), statusCode)
		fpNames := make([]string, 0)
		for _, fp := range a.MatchedFPs {
			fpNames = append(fpNames, fp.Name)
		}
		fpStr := ""
		if len(fpNames) > 0 {
			fpStr = strings.Join(fpNames, ", ")
		}
		xf.SetCellValue(sheet, fmt.Sprintf("D%d", row), fpStr)
		xf.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("D%d", row), dataStyle)
	}

	return xf.SaveAs(path)
}
