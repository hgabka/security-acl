<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Acl\Dbal;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Platforms\SQLServerPlatform;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Schema\ForeignKeyConstraint;
use Doctrine\DBAL\Schema\ForeignKeyConstraint\ReferentialAction;
use Doctrine\DBAL\Schema\Index;
use Doctrine\DBAL\Schema\Index\IndexType;
use Doctrine\DBAL\Schema\PrimaryKeyConstraint;
use Doctrine\DBAL\Schema\Schema as BaseSchema;
use Doctrine\DBAL\Schema\Table;
use ReflectionMethod;

/**
 * The schema used for the ACL system.
 *
 * The tables are built with the editor API of doctrine/dbal 4.5+ (the former createTable()/addColumn()/
 * setPrimaryKey() calls are deprecated and removed in DBAL 5).
 *
 * @author Johannes M. Schmitt <schmittjoh@gmail.com>
 */
final class Schema
{
    protected $options;
    protected $platform;

    private BaseSchema $schema;

    /**
     * @param array $options the names for tables
     */
    public function __construct(array $options, ?Connection $connection = null)
    {
        $this->options = $options;
        $this->platform = $connection ? $connection->getDatabasePlatform() : null;

        $tables = [
            $this->addClassTable(),
            $this->addSecurityIdentitiesTable(),
            $this->addObjectIdentitiesTable(),
            $this->addObjectIdentityAncestorsTable(),
            $this->addEntryTable(),
        ];

        // DBAL's Schema is final by now and its constructor is internal: the editor builds it
        $this->schema = BaseSchema::editor()->setTables(...$tables)->create();
    }

    /**
     * @return list<Table>
     */
    public function getTables(): array
    {
        return $this->schema->getTables();
    }

    /**
     * @return list<string> the SQL statements that create the ACL tables
     */
    public function toSql(AbstractPlatform $platform): array
    {
        return $this->schema->toSql($platform);
    }

    /**
     * @return list<string> the SQL statements that drop the ACL tables
     */
    public function toDropSql(AbstractPlatform $platform): array
    {
        return $this->schema->toDropSql($platform);
    }

    /**
     * Merges ACL schema with the given schema (in place: the schema of the ORM is being generated).
     */
    public function addToSchema(BaseSchema $schema): void
    {
        // DBAL has no public way to add a table to an existing schema without the deprecated createTable()
        $add = new ReflectionMethod(BaseSchema::class, '_addTable');
        foreach ($this->getTables() as $table) {
            $add->invoke($schema, $table);
        }
    }

    /**
     * Builds the class table.
     */
    protected function addClassTable(): Table
    {
        return Table::editor()
            ->setUnquotedName($this->options['class_table_name'])
            ->setColumns(
                $this->idColumn(),
                $this->column('class_type', 'string', ['length' => 200]),
            )
            ->setPrimaryKeyConstraint($this->primaryKey('id'))
            ->addIndex($this->index($this->options['class_table_name'], ['class_type'], true))
            ->create()
        ;
    }

    /**
     * Builds the entry table.
     */
    protected function addEntryTable(): Table
    {
        return Table::editor()
            ->setUnquotedName($this->options['entry_table_name'])
            ->setColumns(
                $this->idColumn(),
                $this->column('class_id', 'integer', ['unsigned' => true]),
                $this->column('object_identity_id', 'integer', ['unsigned' => true, 'notnull' => false]),
                $this->column('field_name', 'string', ['length' => 50, 'notnull' => false]),
                $this->column('ace_order', 'smallint', ['unsigned' => true]),
                $this->column('security_identity_id', 'integer', ['unsigned' => true]),
                $this->column('mask', 'integer'),
                $this->column('granting', 'boolean'),
                $this->column('granting_strategy', 'string', ['length' => 30]),
                $this->column('audit_success', 'boolean'),
                $this->column('audit_failure', 'boolean'),
            )
            ->setPrimaryKeyConstraint($this->primaryKey('id'))
            ->addIndex($this->index($this->options['entry_table_name'], ['class_id', 'object_identity_id', 'field_name', 'ace_order'], true))
            ->addIndex($this->index($this->options['entry_table_name'], ['class_id', 'object_identity_id', 'security_identity_id']))
            ->addForeignKeyConstraint($this->foreignKey($this->options['entry_table_name'], $this->options['class_table_name'], 'class_id', ReferentialAction::CASCADE))
            ->addForeignKeyConstraint($this->foreignKey($this->options['entry_table_name'], $this->options['oid_table_name'], 'object_identity_id', ReferentialAction::CASCADE))
            ->addForeignKeyConstraint($this->foreignKey($this->options['entry_table_name'], $this->options['sid_table_name'], 'security_identity_id', ReferentialAction::CASCADE))
            ->create()
        ;
    }

    /**
     * Builds the object identity table.
     */
    protected function addObjectIdentitiesTable(): Table
    {
        return Table::editor()
            ->setUnquotedName($this->options['oid_table_name'])
            ->setColumns(
                $this->idColumn(),
                $this->column('class_id', 'integer', ['unsigned' => true]),
                $this->column('object_identifier', 'string', ['length' => 100]),
                $this->column('parent_object_identity_id', 'integer', ['unsigned' => true, 'notnull' => false]),
                $this->column('entries_inheriting', 'boolean'),
            )
            ->setPrimaryKeyConstraint($this->primaryKey('id'))
            ->addIndex($this->index($this->options['oid_table_name'], ['object_identifier', 'class_id'], true))
            ->addIndex($this->index($this->options['oid_table_name'], ['parent_object_identity_id']))
            ->addForeignKeyConstraint($this->foreignKey($this->options['oid_table_name'], $this->options['oid_table_name'], 'parent_object_identity_id'))
            ->create()
        ;
    }

    /**
     * Builds the object identity relation table.
     */
    protected function addObjectIdentityAncestorsTable(): Table
    {
        $action = ReferentialAction::CASCADE;
        if ($this->platform instanceof SQLServerPlatform) {
            // MS SQL Server does not support recursive cascading
            $action = ReferentialAction::NO_ACTION;
        }

        return Table::editor()
            ->setUnquotedName($this->options['oid_ancestors_table_name'])
            ->setColumns(
                $this->column('object_identity_id', 'integer', ['unsigned' => true]),
                $this->column('ancestor_id', 'integer', ['unsigned' => true]),
            )
            ->setPrimaryKeyConstraint($this->primaryKey('object_identity_id', 'ancestor_id'))
            ->addForeignKeyConstraint($this->foreignKey($this->options['oid_ancestors_table_name'], $this->options['oid_table_name'], 'object_identity_id', $action))
            ->addForeignKeyConstraint($this->foreignKey($this->options['oid_ancestors_table_name'], $this->options['oid_table_name'], 'ancestor_id', $action))
            ->create()
        ;
    }

    /**
     * Builds the security identity table.
     */
    protected function addSecurityIdentitiesTable(): Table
    {
        return Table::editor()
            ->setUnquotedName($this->options['sid_table_name'])
            ->setColumns(
                $this->idColumn(),
                $this->column('identifier', 'string', ['length' => 200]),
                $this->column('username', 'boolean'),
            )
            ->setPrimaryKeyConstraint($this->primaryKey('id'))
            ->addIndex($this->index($this->options['sid_table_name'], ['identifier', 'username'], true))
            ->create()
        ;
    }

    private function idColumn(): Column
    {
        return $this->column('id', 'integer', ['unsigned' => true, 'autoincrement' => true]);
    }

    private function column(string $name, string $type, array $options = []): Column
    {
        $editor = Column::editor()->setUnquotedName($name)->setTypeName($type);

        if (isset($options['length'])) {
            $editor->setLength($options['length']);
        }
        if ($options['unsigned'] ?? false) {
            $editor->setUnsigned(true);
        }
        if ($options['autoincrement'] ?? false) {
            $editor->setAutoincrement(true);
        }
        if (false === ($options['notnull'] ?? true)) {
            $editor->setNotNull(false);
        }

        return $editor->create();
    }

    private function primaryKey(string ...$columns): PrimaryKeyConstraint
    {
        return PrimaryKeyConstraint::editor()->setUnquotedColumnNames(...$columns)->create();
    }

    private function index(string $table, array $columns, bool $unique = false): Index
    {
        $editor = Index::editor()
            ->setUnquotedName($this->generateName($unique ? 'UNIQ' : 'IDX', $table, $columns))
            ->setUnquotedColumnNames(...$columns)
        ;

        if ($unique) {
            $editor->setType(IndexType::UNIQUE);
        }

        return $editor->create();
    }

    private function foreignKey(string $table, string $referencedTable, string $column, ?ReferentialAction $action = null): ForeignKeyConstraint
    {
        $editor = ForeignKeyConstraint::editor()
            ->setUnquotedName($this->generateName('FK', $table, [$column]))
            ->setUnquotedReferencingColumnNames($column)
            ->setUnquotedReferencedTableName($referencedTable)
            ->setUnquotedReferencedColumnNames('id')
        ;

        if (null !== $action) {
            $editor->setOnDeleteAction($action)->setOnUpdateAction($action);
        }

        return $editor->create();
    }

    /**
     * The same identifier the DBAL generated for the unnamed indexes and foreign keys of the former createTable() based
     * schema (prefix_ + the upper-case CRC32 hashes of the table and the column names), so the names of the existing
     * ACL tables do not change.
     */
    private function generateName(string $prefix, string $table, array $columns): string
    {
        $hash = implode('', array_map(static fn (string $name): string => dechex(crc32($name)), [$table, ...$columns]));

        return strtoupper(substr($prefix.'_'.$hash, 0, 63));
    }
}
