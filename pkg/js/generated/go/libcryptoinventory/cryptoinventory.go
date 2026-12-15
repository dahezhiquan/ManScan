package cryptoinventory

import (
	"ManScan/pkg/js/gojs"
	lib "ManScan/pkg/js/libs/cryptoinventory"
	"github.com/projectdiscovery/goja"
)

var module = gojs.NewGojaModule("nuclei/cryptoinventory")

func init() { module.Set(gojs.Objects{"Probe": lib.Probe}).Register() }

// Enable registers the inventory module in a JavaScript runtime.
func Enable(runtime *goja.Runtime) { module.Enable(runtime) }
