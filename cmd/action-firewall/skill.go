package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/skill"
)

const skillUsage = `Usage:
  action-firewall init [--client CLIENT] [--lang LANG]
  action-firewall skill list
  action-firewall skill install|update CLIENT [--lang LANG]
  action-firewall skill remove CLIENT
  action-firewall skill export DIR [--lang LANG]

Languages: en, zh, ja, ko or auto (terminal locale, English fallback).
Updates preserve the installed language unless --lang is supplied.
Clients: codex, claude-code, cursor, antigravity, workbuddy (Code CLI), opencode.
Installation is per user. Export writes DIR/action-firewall.
These commands do not configure MCP, change gateway permissions or call an AI model.`

func runSkill(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "skill" || len(args) > 1 && (args[1] == "--help" || args[1] == "-h") {
		fmt.Fprintln(out, skillUsage)
		return nil
	}
	verb, client, lang := "install", "", ""
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	initMode := args[0] == "init"
	if initMode {
		flags.StringVar(&client, "client", "", "AI client")
	} else {
		verb = args[1]
		args = args[1:]
		switch verb {
		case "install", "update", "export":
			// Accept --lang both before and after the client or directory.
			if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
				args = append(append([]string{verb}, args[2:]...), args[1])
			}
		case "list", "remove":
		default:
			return errors.New(skillUsage)
		}
	}
	if verb != "remove" && verb != "list" {
		flags.StringVar(&lang, "lang", "", "skill language")
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, skillUsage)
		return nil
	} else if err != nil {
		return errors.New(skillUsage)
	}
	if initMode || verb == "list" {
		if flags.NArg() != 0 {
			return errors.New(skillUsage)
		}
	} else {
		if flags.NArg() != 1 || strings.TrimSpace(flags.Arg(0)) == "" {
			return errors.New(skillUsage)
		}
		client = flags.Arg(0)
	}
	if verb == "export" {
		dest, err := filepath.Abs(filepath.Join(client, "action-firewall"))
		if err != nil {
			return err
		}
		return changeSkill(verb, dest, "", lang, out)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if client == "" {
		pkg, err := skill.Embedded(version, lang)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s (%s)\n%s\n", pkg.UI.Title, version, pkg.UI.Description)
		listSkills(home, out)
		if verb == "list" {
			return nil
		}
		prompts := map[string]string{
			"en": "Install for one client (number or name, blank to cancel)",
			"zh": "选择要安装的客户端（输入编号或名称，直接回车取消）",
			"ja": "インストール先の番号または名前を入力してください（空欄でキャンセル）",
			"ko": "설치할 클라이언트 번호나 이름을 입력하세요 (빈칸은 취소)",
		}
		fmt.Fprint(out, prompts[pkg.Language()], " > ")
		scanner := bufio.NewScanner(in)
		if !scanner.Scan() {
			return scanner.Err()
		}
		client = strings.TrimSpace(scanner.Text())
		if client == "" {
			return nil
		}
		if n, err := strconv.Atoi(client); err == nil && n >= 1 && n <= len(skill.Clients) {
			client = skill.Clients[n-1].Name
		}
	}
	for _, c := range skill.Clients {
		if c.Name == client {
			return changeSkill(verb, c.Path(home), client, lang, out)
		}
	}
	return errors.New(skillUsage)
}

func listSkills(home string, out io.Writer) {
	for i, c := range skill.Clients {
		path := c.Path(home)
		state, lang := "unavailable", "-"
		if pkg, err := skill.ForPath(version, path, ""); err == nil {
			if status, err := pkg.Status(path); err == nil {
				state = status
				if status == "current" || status == "different-version" {
					lang = pkg.Language()
				}
			}
		}
		found := ""
		if _, err := exec.LookPath(c.Command); err == nil {
			found = " (CLI found)"
		}
		fmt.Fprintf(out, "%d. %-12s %-18s %-2s %s%s\n", i+1, c.Name, state, lang, path, found)
	}
}

func changeSkill(verb, path, client, lang string, out io.Writer) error {
	pkg, err := skill.ForPath(version, path, lang)
	if err != nil {
		return err
	}
	status, err := pkg.Change(verb, path)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s %s\n", status, path)
	if verb == "remove" {
		return nil
	}
	token := "action-firewall"
	switch client {
	case "codex", "":
		token = "$action-firewall"
	case "claude-code":
		token = "/action-firewall"
	}
	fmt.Fprintf(out, "%s [%s]\n%s\n", pkg.UI.Title, pkg.Language(), pkg.UI.Description)
	if client != "" {
		help := map[string]string{
			"en": "Open your project in %s and send this message.",
			"zh": "在 %s 中打开项目，发送下面这句话。",
			"ja": "%s でプロジェクトを開き、次のメッセージを送信してください。",
			"ko": "%s에서 프로젝트를 열고 다음 메시지를 보내세요.",
		}
		fmt.Fprintln(out, fmt.Sprintf(help[pkg.Language()], client))
	}
	fmt.Fprintln(out, strings.Replace(pkg.UI.Prompt, "$action-firewall", token, 1))
	return nil
}
