package banner

const art = "" +
	" _       _         _ __  __    __        _       _\n" +
	"| |   __| |  __ _ | '_ \\ \\ \\  / /  __ _ | |     | | __\n" +
	"| |  / _` | / _` || .__/  \\ \\/ /  / _` || |     | |/ /\n" +
	"|_|  \\__,_| \\__,_||_|      \\  /   \\__,_||_|     |   <\n" +
	"                            \\/                  |_|\\_\\\n"

func Render(version string, color bool) string {
	tag := "        github.com/fecailabs  v" + version
	if color {
		return "\x1b[35m" + art + "\x1b[0m\x1b[90m" + tag + "\x1b[0m\n"
	}
	return art + tag + "\n"
}
