//go:build !js

package mysqlsql

import "github.com/pingcap/tidb/pkg/parser/ast"

// tableOptions leaves out what names another server, a file, a tablespace or an
// engine attribute.
var tableOptions = map[ast.TableOptionType]bool{
	ast.TableOptionEngine: true, ast.TableOptionCharset: true, ast.TableOptionCollate: true,
	ast.TableOptionAutoIncrement: true, ast.TableOptionComment: true, ast.TableOptionAvgRowLength: true,
	ast.TableOptionCheckSum: true, ast.TableOptionCompression: true, ast.TableOptionKeyBlockSize: true,
	ast.TableOptionMaxRows: true, ast.TableOptionMinRows: true, ast.TableOptionDelayKeyWrite: true,
	ast.TableOptionRowFormat: true, ast.TableOptionStatsPersistent: true, ast.TableOptionPackKeys: true,
}

// alterations leaves out tablespaces, secondary engines and what only TiDB knows.
var alterations = map[ast.AlterTableType]bool{
	ast.AlterTableOption: true, ast.AlterTableAddColumns: true, ast.AlterTableAddConstraint: true,
	ast.AlterTableDropColumn: true, ast.AlterTableDropPrimaryKey: true, ast.AlterTableDropIndex: true,
	ast.AlterTableDropForeignKey: true, ast.AlterTableModifyColumn: true, ast.AlterTableChangeColumn: true,
	ast.AlterTableRenameColumn: true, ast.AlterTableRenameTable: true, ast.AlterTableAlterColumn: true,
	ast.AlterTableLock: true, ast.AlterTableAlgorithm: true, ast.AlterTableRenameIndex: true, ast.AlterTableForce: true,
	ast.AlterTableAddPartitions: true, ast.AlterTableCoalescePartitions: true, ast.AlterTableDropPartition: true,
	ast.AlterTableTruncatePartition: true, ast.AlterTablePartition: true, ast.AlterTableRemovePartitioning: true,
	ast.AlterTableReorganizePartition: true, ast.AlterTableExchangePartition: true,
	ast.AlterTableWithValidation: true, ast.AlterTableWithoutValidation: true,
	ast.AlterTableEnableKeys: true, ast.AlterTableDisableKeys: true, ast.AlterTableAlterCheck: true,
	ast.AlterTableDropCheck: true, ast.AlterTableIndexInvisible: true, ast.AlterTableOrderByColumns: true,
}
